#!/usr/bin/env python3
# PYTHON_ARGCOMPLETE_OK
"""Unified front door for the F' topology lint analyses.

``fprime-lint`` is one entry point over every lint-style analysis in this
package. It works two ways:

* **Aggregate** (``fprime-lint <path>`` or ``fprime-lint all <path>``) builds the
  ``TopologyGraph`` and C++ flow map *once* and runs every finding-producing
  analysis over it, emitting one ranked report. ``--select`` narrows the set,
  ``--json`` emits the union as a findings array, and ``--fail-on`` gates the
  exit code over the whole union.
* **Deep-dive** (``fprime-lint data-race <path> --call-chains`` etc.) delegates to
  one analyzer's own logic and preserves its full rich output (call chains, ABBA
  witnesses, mermaid, rate columns). These mirror the standalone
  ``fprime-*-analyzer`` entry points, which remain for back-compat.

The aggregate's uniform-``Finding`` source is the ``checks.py`` registry. The
analyses whose native result is not a ``Finding`` - guarded-port deadlocks,
async-queue priority inversions, tainted-assert reachability - are mapped into
``Finding``s by small adapters here, so they rank and de-duplicate alongside the
registry. Their rich views stay in the deep-dive subcommands.
"""

import argparse
import json
import logging
import sys
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace
from typing import Callable, Dict, List, Optional, Set, Tuple

from . import (
    assert_analyzer,
    async_queue_analyzer,
    cli,
    data_race_analyzer,
    guarded_port_analyzer,
    rules,
    topology_checks,
)
from .checks import (
    CHECKS,
    Check,
    Finding,
    run_checks,
    subject_component,
    subject_instance,
    subject_member,
)
from .port_flow import UnresolvedFlowError
from .topology_graph import PortKey, Severity, TopologyGraph

logger = logging.getLogger(__name__)


# ----------------------------------------------------------------------
# Deep-dive subcommands: each delegates to an analyzer's reusable run/args pair
# ----------------------------------------------------------------------

# subcommand id -> (module exposing add_cli_arguments/run, one-line description)
DEEP_DIVES: Dict[str, tuple] = {
    "data-race": (data_race_analyzer, "Member data races, who reaches them, and call chains"),
    "guarded-port": (guarded_port_analyzer, "Guarded-port lock-order deadlocks with ABBA witnesses"),
    "async-queue": (async_queue_analyzer, "Async queue pressure, drain context, and rate columns"),
    "assert": (assert_analyzer, "Input-tainted FW_ASSERT reachability (DoS hazard)"),
    "check": (topology_checks, "The checks.py registry of static topology checks"),
}

# Every routable verb. "all" is the explicit alias for the aggregate.
SUBCOMMANDS: Set[str] = set(DEEP_DIVES) | {"all"}


# ----------------------------------------------------------------------
# Aggregate adapters: map non-Finding analyzer results into Findings
# ----------------------------------------------------------------------


def _guarded_port_findings(graph: TopologyGraph) -> List[Finding]:
    """Guarded-port deadlock findings, mapped into the uniform Finding shape.

    The rich per-edge witnesses live in the deep-dive; here each cycle collapses
    to one finding whose subject is the lock order and whose category is the kind
    (ABBA / SELF_DEADLOCK).
    """
    analyzer = guarded_port_analyzer.GuardedPortAnalyzer(graph)
    out: List[Finding] = []
    for finding in analyzer.run():
        order = " -> ".join([*finding.cycle, finding.cycle[0]])
        out.append(
            Finding(
                check="guarded-port",
                severity=finding.severity,
                subject=order,
                message=finding.detail,
                evidence=[
                    f"hold {edge.holder}, lock {edge.acquired}"
                    for edge in finding.edges
                ],
                category=str(finding.kind),
                code=guarded_port_analyzer.KIND_CODE.get(finding.kind, ""),
            )
        )
    return out


def _producer_source(producer) -> Tuple[str, str]:
    """(instance, output-port) parsed from a producer's ``instance.port`` label.

    The instance may be dotted (``producer0.dp``); the port never is, so split on
    the last dot."""
    instance, _, port = producer.source.rpartition(".")
    return instance, port


def _real_enqueue_threads(graph: TopologyGraph, instance: str, out_port: str) -> Set[str]:
    """Real thread origins that actually enqueue through a producer's output port.

    The async-queue analyzer records the producer instance's OWN thread, which is
    ``None`` for a passive relay (a data-product forwarder feeding a downstream
    manager's async input) - so a real inversion, where a prioritized driver pumps a
    passive forwarder into the queue, is missed. Recover the true driver(s) with
    threads_reaching over the producer's input ports whose handler emits on
    ``out_port``. Defensive against a stub graph (returns empty)."""
    instances = getattr(graph, "instances", {})
    info = instances.get(instance)
    if info is None or not hasattr(graph, "outputs_for"):
        return set()
    threads: Set[str] = set()
    for port, kinds in info.input_ports.items():
        entries = {
            entry for kind in kinds for entry in info.flow_entries(port, kind)
        }
        if any(out_port in graph.outputs_for(info, entry) for entry in entries):
            threads |= {
                origin
                for origin in graph.threads_reaching(PortKey(instance, port))
                if origin.startswith("<thread:")
            }
    return threads


def _effective_producer(graph: TopologyGraph, producer) -> Tuple[str, Optional[int]]:
    """(kind, priority) of the thread that really enqueues.

    An active/queued producer with a known priority is used directly. A passive
    (or unresolved) producer is resolved to the highest-priority real driver
    thread reaching its emit - the FN fix for a passive relay whose driver
    outranks the drain."""
    if producer.thread_kind in ("active", "queued") and producer.thread_priority is not None:
        return producer.thread_kind, producer.thread_priority
    instance, out_port = _producer_source(producer)
    priorities = [
        priority
        for origin in _real_enqueue_threads(graph, instance, out_port)
        if (priority := Check.thread_priority(graph, origin)) is not None
    ]
    if not priorities:
        return producer.thread_kind, producer.thread_priority
    # A real named driver thread pumps the relay; rank it at its top priority.
    return "active", max(priorities)


def _can_sustain_burst(graph: TopologyGraph, instance: str, out_port: str) -> bool:
    """Whether the producer can SUSTAIN a rate exceeding the drain - the WARNING
    gate. Structurally, the evidence is a burst: the emitting handler drives this
    output port inside a loop (looped_ports), so one stimulus enqueues many
    messages. A one-emit-per-message shape (self-throttled control plane, a 1:1
    reply, a rate-group->worker tick) cannot outrun the drain by fan-out, so it
    stays a bare priority ordering (INFO). Defensive against a stub graph."""
    instances = getattr(graph, "instances", {})
    info = instances.get(instance)
    if info is None or not hasattr(graph, "flow"):
        return False
    for port, kinds in info.input_ports.items():
        for kind in kinds:
            for entry in info.flow_entries(port, kind):
                if out_port in graph.flow.facet(
                    info.component_name, entry, "looped_ports"
                ):
                    return True
    return False


def _queue_inversion(
    graph: TopologyGraph, producer, drain_priority: Optional[int]
) -> Optional[Tuple[Severity, str, int]]:
    """(severity, kind, priority) when a producer outranks the drain, else None.

    WARNING only with burst/loop evidence the producer can sustain a rate above
    the drain; a bare priority ordering is INFO (the shapes that flooded the old
    check - control-plane self-throttle, 1:1 reply, rate-group tick - are all
    non-burst, so they demote to INFO here)."""
    kind, priority = _effective_producer(graph, producer)
    if priority is None or drain_priority is None or priority <= drain_priority:
        return None
    instance, out_port = _producer_source(producer)
    severity = (
        Severity.WARNING
        if _can_sustain_burst(graph, instance, out_port)
        else Severity.INFO
    )
    return severity, kind, priority


def _prio_suffix(priority: Optional[int]) -> str:
    return f" priority {priority}" if priority is not None else ""


def _drain_phrase(drain_priority) -> str:
    return (
        f"priority {drain_priority}" if drain_priority is not None else "unknown priority"
    )


def _outrank_note(severity: Severity) -> str:
    return (
        "the producer bursts (loop emit), so it can sustain a rate above the drain"
        if severity == Severity.WARNING
        else "a bare priority ordering (no sustained-rate/burst evidence)"
    )


def _async_queue_findings(graph: TopologyGraph) -> List[Finding]:
    """Async-queue priority hazards, mapped into the uniform Finding shape.

    Two hazards carry over: a producer thread that outranks the queue's drain
    thread (an inversion), and work re-queued onto its own queue at a lower
    priority. The full producer/consumer table stays in the deep-dive.

    The producer's real enqueue thread is resolved through threads_reaching, so a
    passive relay's true driver is seen (FN fix), and WARNING is reserved for a
    producer with burst/loop evidence it can sustain a rate above the drain -
    a bare priority ordering is INFO (FP fix). A command queue is one queue per
    async command opcode, all fed by the one command-dispatcher output port;
    those collapse to one finding per (destination, producer, drain, severity),
    counting the opcodes.
    """
    aq = async_queue_analyzer
    out: List[Finding] = []
    # No rate model: the aggregate reports structure, not fill times.
    for row in aq.analyze(graph, {}):
        dest_info = graph.instances.get(row.destination)
        cmd_port = dest_info.cmd_port if dest_info is not None else None
        drain = _drain_phrase(row.drain_thread_priority)
        # (producer identity, kind, priority, severity) -> [source, opcode count]
        # for the per-opcode command queues, collapsed across opcodes.
        commands: Dict[Tuple, List] = {}
        for group in row.inbound_ports:
            is_command = (
                cmd_port is not None
                and group.destination_port.startswith(f"{cmd_port}:")
            )
            for producer in group.producers:
                inversion = _queue_inversion(graph, producer, row.drain_thread_priority)
                if inversion is None:
                    continue  # at/below drain, or unresolved: not an inversion
                severity, kind, priority = inversion
                if is_command:
                    key = (producer.source, kind, priority, severity)
                    entry = commands.setdefault(key, [producer.source, 0])
                    entry[1] += 1
                    continue
                prio = _prio_suffix(priority)
                out.append(
                    Finding(
                        check="async-queue",
                        severity=severity,
                        subject=f"{row.destination}.{group.destination_port}",
                        message=(
                            f"{producer.source} ({kind}{prio}) feeds this queue, "
                            f"whose drain thread is {drain}. A higher-priority "
                            f"producer can outrun the drain."
                        ),
                        evidence=[
                            f"producer: {producer.source} ({kind}{prio})",
                            f"drain thread: {drain}",
                            f"note: {_outrank_note(severity)}",
                        ],
                        category="priority-inversion",
                        code=rules.FTA_ASYNC_PRODUCER_OUTRANKS,
                    )
                )
        for (source, kind, priority, severity), (_source, count) in sorted(
            commands.items()
        ):
            prio = _prio_suffix(priority)
            plural = "command" if count == 1 else "commands"
            out.append(
                Finding(
                    check="async-queue",
                    severity=severity,
                    subject=f"{row.destination}.{cmd_port}",
                    message=(
                        f"{count} async {plural} from {source} "
                        f"({kind}{prio}) feed this command queue, "
                        f"whose drain thread is {drain}. A higher-priority producer "
                        f"can outrun the drain."
                    ),
                    evidence=[
                        f"producer: {source} ({kind}{prio})",
                        f"async commands: {count}",
                        f"drain thread: {drain}",
                        f"note: {_outrank_note(severity)}",
                    ],
                    category="priority-inversion",
                    code=rules.FTA_ASYNC_PRODUCER_OUTRANKS,
                )
            )
    out.extend(
        Finding(
            check="async-queue",
            severity=Severity.WARNING,
            subject=drop.instance,
            message=(
                f"work arriving on {drop.from_port} (priority {drop.from_priority}) "
                f"is re-queued onto {drop.to_port} (priority {drop.to_priority}) of "
                f"the same component, so the rest of the chain waits behind "
                f"everything queued above it."
            ),
            evidence=[
                f"from: {drop.from_port} (priority {drop.from_priority})",
                f"to: {drop.to_port} (priority {drop.to_priority})",
            ],
            category="requeue-drop",
            code=rules.FTA_ASYNC_REQUEUE_DROP,
        )
        for drop in aq.find_requeue_drops(graph)
    )
    return out


def _assert_findings(graph: TopologyGraph) -> List[Finding]:
    """Input-tainted assert findings, mapped into the uniform Finding shape."""
    out: List[Finding] = []
    for finding in assert_analyzer.analyze(graph):
        evidence = [
            f"FW_ASSERT({finding.cond})  {finding.file}:{finding.line}",
            assert_analyzer.source_line([finding]),
            assert_analyzer.taint_line(finding),
        ]
        if finding.reaching:
            evidence.append("reachable from: " + ", ".join(finding.reaching))
        out.append(
            Finding(
                check="assert",
                severity=finding.severity,
                subject=f"{finding.instance}.{finding.handler}",
                message=(
                    f"{finding.handler} has an FW_ASSERT tainted by external input "
                    f"via {finding.source}; a tripped assert reboots the FSW."
                ),
                evidence=evidence,
                category=finding.source,
                code=assert_analyzer.code_for(finding.source),
            )
        )
    return out


@dataclass(frozen=True)
class Adapter:
    """One aggregate analysis whose native output is adapted into Findings."""

    id: str
    description: str
    requires_flow: bool
    run: Callable[[TopologyGraph], List[Finding]]


# The finding-producing analyses that are not registry checks.
ADAPTERS: List[Adapter] = [
    Adapter(
        "guarded-port",
        "Guarded-port lock-order deadlocks (ABBA, self-deadlock)",
        True,
        _guarded_port_findings,
    ),
    Adapter(
        "async-queue",
        "Async queue priority inversions and re-queue drops",
        True,
        _async_queue_findings,
    ),
    Adapter(
        "assert",
        "Input-tainted FW_ASSERT reachability (DoS hazard)",
        True,
        _assert_findings,
    ),
]


def _check_ids() -> Set[str]:
    return {check.id for check in CHECKS}


def _adapter_ids() -> Set[str]:
    return {adapter.id for adapter in ADAPTERS}


def _descriptions() -> Dict[str, str]:
    """analysis id -> one-line description, for section headers."""
    described = {check.id: check.name for check in CHECKS}
    described.update({adapter.id: adapter.description for adapter in ADAPTERS})
    return described


# ----------------------------------------------------------------------
# Aggregate report
# ----------------------------------------------------------------------


def _dedup(findings: List[Finding]) -> List[Finding]:
    """Drop identical findings (same analysis, severity, subject, message).

    Analyses do not overlap in subject space today, but merging several sources
    into one report makes exact duplicates possible; collapse them so a count is
    honest.
    """
    seen: Set[tuple] = set()
    out: List[Finding] = []
    for finding in findings:
        key = (finding.check, finding.severity, finding.subject, finding.message)
        if key in seen:
            continue
        seen.add(key)
        out.append(finding)
    return out


def _rank(findings: List[Finding]) -> List[Finding]:
    """ERROR before WARNING before INFO, then by analysis and subject."""
    return sorted(findings, key=lambda f: (-f.severity.rank, f.check, f.subject))


# ----------------------------------------------------------------------
# Instance consolidation: the same issue on different instances of one component
# type collapses to one row. This is what the data-race deep-dive already does
# for its own findings (see data_race_analyzer._group_by_type / _render); the
# aggregate applies it across every analysis. Its plain de-dup only merges
# byte-identical findings, so 79 instances of one filter component each invoking
# the same unconnected port stay 79 rows there and one here.
# ----------------------------------------------------------------------

# Cap for any list that grows with topology size (instances, deployments): show
# this many, then "(+N more)". Matches the data-race report's instance-list cap.
_LIST_CAP = 8


def _capped(names: List[str], cap: int = _LIST_CAP) -> str:
    """A comma-joined list, capped with a ``(+N more)`` tail past ``cap``."""
    listed = ", ".join(names[:cap])
    if len(names) > cap:
        listed += f", (+{len(names) - cap} more)"
    return listed


@dataclass(frozen=True)
class Consolidated:
    """One display row after instance consolidation.

    ``finding`` is the representative (its code, severity, message and evidence
    are shown). ``subject`` is the row's display subject: the original subject
    when a single instance fires it, or ``<ComponentType>.<member>`` when many
    do. ``instances`` is every distinct instance path in the group (its length is
    the instance count). ``deployments`` is the deployment scope from the
    cross-deployment merge - empty for the single-deployment aggregate.
    """

    finding: Finding
    subject: str
    instances: Tuple[str, ...]
    deployments: Tuple[str, ...] = ()


def _consolidation_key(graph: TopologyGraph, finding: Finding) -> tuple:
    """The group a finding consolidates into: same analysis, code, severity,
    component type and instance-relative subject. Code and check are both kept so
    a codeless finding still never merges across analyses, and severity is kept so
    the per-group rollup stays a single, honest verdict."""
    return (
        finding.check,
        finding.code,
        finding.severity,
        subject_component(graph, finding.subject),
        subject_member(finding.subject),
    )


def _row(
    representative: Finding,
    key: tuple,
    instances: Tuple[str, ...],
    deployments: Tuple[str, ...],
) -> Consolidated:
    component, relative = key[3], key[4]
    # Many instances: name the component type (the instances are listed below);
    # a single instance keeps its full original subject so it reads unchanged.
    subject = (
        f"{component}.{relative}"
        if len(instances) > 1 and component
        else representative.subject
    )
    return Consolidated(representative, subject, instances, deployments)


def _consolidate_findings(
    findings: List[Finding], graph: TopologyGraph
) -> List[Consolidated]:
    """Collapse findings that are the same issue on different instances of one
    component type into one row (single-deployment aggregate)."""
    groups: Dict[tuple, List[Finding]] = {}
    order: List[tuple] = []
    for finding in findings:
        key = _consolidation_key(graph, finding)
        if key not in groups:
            groups[key] = []
            order.append(key)
        groups[key].append(finding)
    out: List[Consolidated] = []
    for key in order:
        members = groups[key]
        representative = min(members, key=lambda f: f.subject)
        instances = tuple(sorted(subject_instance(f.subject) for f in members))
        out.append(_row(representative, key, instances, ()))
    return out


def _consolidate_merged(
    merged: List["MergedFinding"], graph: TopologyGraph
) -> List[Consolidated]:
    """Collapse merged (cross-deployment) findings across instances of one
    component type, unioning each group's deployment scope. Composes the two
    collapses: a row can span both instances and deployments."""
    groups: Dict[tuple, Dict] = {}
    order: List[tuple] = []
    for item in merged:
        key = _consolidation_key(graph, item.finding)
        group = groups.get(key)
        if group is None:
            group = {"members": [], "deployments": set()}
            groups[key] = group
            order.append(key)
        group["members"].append(item)
        group["deployments"].update(item.deployments)
    out: List[Consolidated] = []
    for key in order:
        group = groups[key]
        representative = min(
            group["members"], key=lambda m: m.finding.subject
        ).finding
        instances = tuple(
            sorted({subject_instance(m.finding.subject) for m in group["members"]})
        )
        deployments = tuple(sorted(group["deployments"]))
        out.append(_row(representative, key, instances, deployments))
    return out


def _rank_rows(rows: List[Consolidated]) -> List[Consolidated]:
    """ERROR before WARNING before INFO, then by analysis and display subject."""
    return sorted(
        rows,
        key=lambda r: (-r.finding.severity.rank, r.finding.check, r.subject),
    )


def _render_row(row: Consolidated, total_deployments: int) -> List[str]:
    """One consolidated row: the headline (subject, code, label, and a suffix
    naming its deployment scope and/or instance count), an ``instances:`` line
    when it collapses many, then the representative's evidence."""
    finding = row.finding
    tags: List[str] = []
    if row.deployments:
        tags.append(_attribution(row.deployments, total_deployments))
    if len(row.instances) > 1:
        tags.append(f"{len(row.instances)} instances")
    suffix = f"({', '.join(tags)})" if tags else ""

    lines = [
        "  "
        + rules.headline(
            finding.severity.value.upper(), finding.code, row.subject, suffix
        )
    ]
    if len(row.instances) > 1:
        lines.append(f"      instances: {_capped(list(row.instances))}")
    lines.extend(f"      {item}" for item in finding.evidence)
    lines.append("")
    return lines


def _counts_by_analysis(findings: List[Finding]) -> Dict[str, Dict[str, int]]:
    counts: Dict[str, Dict[str, int]] = {}
    for finding in findings:
        bucket = counts.setdefault(
            finding.check, {"error": 0, "warning": 0, "info": 0}
        )
        bucket[finding.severity.value] += 1
    return counts


def _count_phrase(bucket: Dict[str, int]) -> str:
    parts = [
        f"{bucket[name]} {name}"
        for name in ("error", "warning", "info")
        if bucket[name]
    ]
    return ", ".join(parts)


def _severity_counts(findings: List[Finding]) -> Dict[str, int]:
    """Total findings per severity, over the whole set."""
    counts = {"error": 0, "warning": 0, "info": 0}
    for finding in findings:
        counts[finding.severity.value] += 1
    return counts


def _severity_split(counts: Dict[str, int]) -> str:
    """Rollup phrase for the total line: ``121 error · 1013 warning · 216 info``.

    Errors first and always shown (even 0); a zero warning/info is dropped so a
    clean run reads ``0 error`` rather than trailing empties.
    """
    parts = [f"{counts['error']} error"]
    parts += [f"{counts[name]} {name}" for name in ("warning", "info") if counts[name]]
    return " · ".join(parts)


def _severity_floor(level: Optional[str]) -> int:
    """Min rank a finding must meet under --severity; -1 (below INFO) shows all."""
    return Severity(level).rank if level else -1


def format_aggregate_report(
    consolidated: List[Consolidated],
    raw_count: int,
    skipped: List[str],
    ran: List[str],
    graph: TopologyGraph,
    severity: Optional[str] = None,
) -> str:
    """One ranked, grouped report over the union of every analysis run.

    ``consolidated`` is one row per distinct issue: the same issue on many
    instances of one component type is collapsed (mirroring the data-race
    deep-dive), so ``len(consolidated)`` is the distinct-issue count and
    ``raw_count`` the raw finding count each row's instance list expands to.

    ``severity`` is the --severity min-level filter (or None). It trims only the
    detail sections; the rollup and the per-analysis index always report the true
    full counts, so the reader can see what is hidden.
    """
    lines: List[str] = ["=" * 72, "F' Lint - unified topology analysis", "=" * 72, ""]

    flow_lookups = graph.flow.stats_precise + graph.flow.stats_conservative
    flow_summary = (
        f"{graph.flow.stats_precise}/{flow_lookups}"
        if flow_lookups
        else ("not available" if graph.flow.is_empty else "not required")
    )
    if graph.flow.stats_conservative:
        flow_summary += f" ({graph.flow.stats_conservative} conservative)"

    representatives = [row.finding for row in consolidated]
    split = _severity_split(_severity_counts(representatives))
    summary = (
        ("Component instances", str(len(graph.instances))),
        ("C++ handlers resolved", flow_summary),
        ("Analyses run", str(len(ran))),
        (
            "Findings",
            f"{len(consolidated)} issue(s) across {raw_count} instance(s)   —   {split}",
        ),
    )
    width = max(len(label) for label, _ in summary)
    lines.extend(f"{label + ':':<{width + 2}} {value}" for label, value in summary)
    if severity:
        lines.append(f"(showing: {severity} and above)")
    lines.append("")

    lines.extend(f"SKIPPED {note}" for note in skipped)
    if skipped:
        lines.append("")

    if not consolidated:
        lines.append("No findings.")
        lines.append("")
        return "\n".join(lines)

    lines.extend(rules.legend(f.code for f in representatives))
    lines.append("")

    described = _descriptions()
    counts = _counts_by_analysis(representatives)

    # Per-analysis summary, worst-first, so the reader sees where the weight is.
    lines.append("Findings by analysis:")
    lines.extend(
        f"  {analysis:32} {_count_phrase(counts[analysis])}"
        for analysis in sorted(counts, key=lambda a: (-_group_rank(counts[a]), a))
    )
    lines.append("")

    # Detail sections, grouped by analysis, groups ordered worst-first. Only the
    # detail is filtered by --severity; counts above stay full.
    floor = _severity_floor(severity)
    grouped: Dict[str, List[Consolidated]] = {}
    for row in consolidated:
        if row.finding.severity.rank < floor:
            continue
        grouped.setdefault(row.finding.check, []).append(row)

    for analysis in sorted(
        grouped, key=lambda a: (-_group_rank(counts[a]), a)
    ):
        lines.append("-" * 72)
        header = analysis
        if analysis in described:
            header += f"   ({described[analysis]})"
        lines.append(header)
        lines.append("-" * 72)
        for row in sorted(
            grouped[analysis], key=lambda r: (-r.finding.severity.rank, r.subject)
        ):
            lines.extend(_render_row(row, 0))
    return "\n".join(lines)


def _group_rank(bucket: Dict[str, int]) -> int:
    """The worst severity present in a per-analysis count bucket."""
    for rank, name in ((2, "error"), (1, "warning"), (0, "info")):
        if bucket[name]:
            return rank
    return -1


def _aggregate_json(
    consolidated: List[Consolidated],
    skipped: List[str],
    ran: List[str],
    severity: Optional[str] = None,
) -> str:
    # summary is over the full consolidated union; only the findings array honors
    # --severity. Each row is one distinct issue with the instances it fires on.
    counts = _counts_by_analysis([row.finding for row in consolidated])
    floor = _severity_floor(severity)
    shown = [r for r in consolidated if r.finding.severity.rank >= floor]
    return json.dumps(
        {
            "findings": [
                {
                    # Both keys carry the analysis id, so a consumer can key on
                    # whichever it expects.
                    "analysis": row.finding.check,
                    "check": row.finding.check,
                    "code": row.finding.code,
                    "severity": row.finding.severity.value,
                    "subject": row.subject,
                    "message": row.finding.message,
                    "evidence": row.finding.evidence,
                    "category": row.finding.category,
                    # Every instance this issue fires on, and the count it expands
                    # to (one distinct issue, N real occurrences).
                    "instances": [i for i in row.instances if i],
                    "instance_count": len(row.instances),
                }
                for row in _rank_rows(shown)
            ],
            "skipped": skipped,
            "analyses_run": sorted(ran),
            "summary": {analysis: counts[analysis] for analysis in sorted(counts)},
        },
        indent=2,
    )


# ----------------------------------------------------------------------
# --list
# ----------------------------------------------------------------------


def _explain(code: str) -> int:
    """Print the full description of a rule code, or error on an unknown one."""
    try:
        print(rules.explain(code))
    except KeyError:
        known = ", ".join(sorted(rules.RULES))
        logger.error(f"Unknown rule code: {code}. Known codes: {known}")
        return 1
    return 0


def _print_analyses() -> None:
    """List the aggregate analyses (id, description, C++ flow need) and verbs."""
    print("Aggregate analyses (choose a subset with --select id1,id2):")
    for check in CHECKS:
        needs = "  [needs C++ flow]" if check.requires_flow else ""
        print(f"  {check.id:32} {check.name}{needs}")
    for adapter in ADAPTERS:
        needs = "  [needs C++ flow]" if adapter.requires_flow else ""
        print(f"  {adapter.id:32} {adapter.description}{needs}")
    print()
    print("Deep-dive subcommands (full native output):")
    for name, (_module, description) in DEEP_DIVES.items():
        print(f"  {name:32} {description}")


# ----------------------------------------------------------------------
# Aggregate command
# ----------------------------------------------------------------------


def _complete_select(prefix="", **_):
    """Tab-complete a comma-separated ``--select`` value against the analysis
    ids: offer the id after the last comma, and don't re-offer already-chosen
    ones. Comma is not a bash word-break, so the whole value is one word and each
    candidate carries the ``id1,id2,`` prefix already typed."""
    base = prefix[: prefix.rfind(",") + 1]  # "" or everything up to the last comma
    partial = prefix[len(base) :]
    used = {token for token in base.split(",") if token}
    return [
        base + analysis_id
        for analysis_id in sorted(_check_ids() | _adapter_ids())
        if analysis_id.startswith(partial) and analysis_id not in used
    ]


def build_aggregate_parser() -> argparse.ArgumentParser:
    """The parser for the aggregate / ``all`` mode and ``--list``."""
    parser = argparse.ArgumentParser(
        prog="fprime-lint",
        description=(
            "Unified F' topology linter. With no subcommand (or 'all'), every "
            "finding-producing analysis runs over one graph load and produces one "
            "ranked report."
        ),
        epilog=(
            "Deep-dive subcommands (full native output): "
            + ", ".join(sorted(DEEP_DIVES))
            + ". Run 'fprime-lint --list' to see the aggregate analyses, or "
            "'fprime-lint <subcommand> --help' for a deep-dive's own options."
        ),
    )
    # Shared source context: path, -j/--jobs, --permissive, -v, --deployment.
    cli.add_topology_args(parser)
    parser.add_argument(
        "--all-deployments",
        action="store_true",
        help=(
            "Analyze every deployment topology found under the path in one run, "
            "building the C++ flow map once per shared build cache and reusing it "
            "across deployments. Mutually exclusive with --deployment"
        ),
    )
    parser.add_argument(
        "--output",
        type=Path,
        help="Write the text report to this file instead of stdout",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit the merged findings as a JSON array on stdout",
    )
    parser.add_argument(
        "--fail-on",
        choices=[s.value for s in Severity] + ["never"],
        default="error",
        help="Exit non-zero when a finding at or above this severity is in the union",
    )
    parser.add_argument(
        "--severity",
        choices=[s.value for s in Severity],
        default=None,
        help=(
            "Min-level output filter: show only findings at or above this severity "
            "in the detail sections and --json (default: show all). Does not change "
            "the summary rollup, the 'Findings by analysis' index, or the --fail-on "
            "exit gate, which always reflect the full finding set"
        ),
    )
    select = parser.add_argument(
        "--select",
        metavar="IDS",
        help=(
            "Comma-separated analysis ids or FTA-NNNNN rule codes to run "
            "(default: all); a code selects the analysis that owns it. See --list"
        ),
    )
    select.completer = _complete_select
    parser.add_argument(
        "--list",
        action="store_true",
        help="List the available analyses and subcommands, then exit",
    )
    parser.add_argument(
        "--explain",
        metavar="CODE",
        help="Print the full description of a rule code (FTA-NNNNN), then exit",
    )
    return parser


def _collect_findings(
    graph: TopologyGraph, selected: Optional[Set[str]]
) -> tuple:
    """Run the selected checks and adapters over one graph.

    Returns ``(findings, skipped_notes, ran_ids)``. Both aggregate paths (one
    deployment and --all-deployments) share this so they apply the identical
    flow-skip discipline and never let one analysis kill the run.
    """
    check_ids = _check_ids()
    findings: List[Finding] = []
    skipped: List[str] = []
    ran: List[str] = []

    # Registry checks: run_checks owns the flow-skip and per-check error handling.
    # Passing an empty set would make it run everything, so guard that explicitly.
    selected_checks = None if selected is None else (selected & check_ids)
    if selected is None or selected_checks:
        check_findings, check_skipped = run_checks(graph, selected_checks)
        findings.extend(check_findings)
        skipped.extend(check_skipped)
        skipped_ids = {note.split(":", 1)[0] for note in check_skipped}
        ran.extend(
            check.id
            for check in CHECKS
            if (selected is None or check.id in selected_checks)
            and check.id not in skipped_ids
        )

    # Adapters: replicate run_checks' discipline (skip when flow is unavailable,
    # never let one analysis kill the run).
    flow_unavailable = graph.flow.is_empty and graph.flow.strict
    for adapter in ADAPTERS:
        if selected is not None and adapter.id not in selected:
            continue
        if adapter.requires_flow and flow_unavailable:
            skipped.append(
                f"{adapter.id}: needs C++ call-flow analysis "
                f"(or --permissive to accept the over-approximation)"
            )
            continue
        try:
            findings.extend(adapter.run(graph))
            ran.append(adapter.id)
        except UnresolvedFlowError as e:
            skipped.append(f"{adapter.id}: unresolved C++ flow for {e.component}.{e.entry}")
        except Exception as e:  # pragma: no cover - one analysis must not kill the run
            logger.error(f"analysis {adapter.id} failed: {e}")
            skipped.append(f"{adapter.id}: failed with {type(e).__name__}: {e}")

    return findings, skipped, ran


def _resolve_selection(args) -> tuple:
    """Parse and validate ``--select``. Returns ``(selected, error_code)`` where
    ``selected`` is the set of analysis ids to run (or None for all) and
    ``error_code`` is non-None only when an unknown token was named.

    A token is either an analysis id (see --list) or an ``FTA-NNNNN`` rule code,
    which resolves to the analysis that owns it (rules.py) - so ``--select
    FTA-90203`` runs whichever check emits that code. Mixed lists are fine."""
    if not args.select:
        return None, None
    all_ids = _check_ids() | _adapter_ids()
    selected: Set[str] = set()
    unknown: List[str] = []
    for raw in args.select.split(","):
        token = raw.strip()
        if not token:
            continue
        if token in all_ids:
            selected.add(token)
        elif token in rules.RULES:
            selected.add(rules.rule(token).analysis)
        else:
            unknown.append(token)
    if unknown:
        logger.error(
            f"Unknown analysis id(s) or rule code(s): {', '.join(sorted(unknown))}"
        )
        return None, 1
    return selected, None


def run_aggregate(args) -> int:
    """Run every selected analysis over one graph and emit one merged report."""
    if getattr(args, "explain", None):
        return _explain(args.explain)

    if getattr(args, "list", False):
        _print_analyses()
        return 0

    # --all-deployments discovers every deployment itself, so pinning one with
    # --deployment is contradictory. Reject it before any expensive work.
    if getattr(args, "all_deployments", False):
        if getattr(args, "deployment", None):
            logger.error(
                "--all-deployments cannot be combined with --deployment; "
                "--all-deployments discovers every deployment itself"
            )
            return 1
        return run_all_deployments(args)

    selected, error = _resolve_selection(args)
    if error is not None:
        return error

    try:
        # allow_empty: with no C++ flow, flow-dependent analyses are skipped with
        # a note rather than refused - the aggregate is the "run everything" door.
        graph = cli.load_graph(args, cli.load_flow(args, allow_empty=True))
    except UnresolvedFlowError as e:
        return cli.report_unresolved(e)
    except cli.CliError as e:
        return cli.report_error(e, args.verbose)

    findings, skipped, ran = _collect_findings(graph, selected)
    findings = _dedup(findings)
    # Consolidate for display only: the same issue on many instances of one
    # component type is one row. The gate below still counts the raw findings.
    consolidated = _consolidate_findings(findings, graph)

    # --severity trims the printed detail / JSON only; the gate below still counts
    # the full union, so --severity error --fail-on warning hides warnings but
    # still exits on them.
    severity = getattr(args, "severity", None)
    report = format_aggregate_report(
        consolidated, len(findings), skipped, ran, graph, severity
    )
    if args.json:
        # JSON is the requested product; keep stdout clean for piping and send
        # the text report to --output only when one was given.
        if args.output:
            cli.write_or_print(report, args.output)
        print(_aggregate_json(consolidated, skipped, ran, severity))
    else:
        cli.write_or_print(report, args.output)

    if args.fail_on == "never":
        return 0
    threshold = Severity(args.fail_on).rank
    return len([f for f in findings if f.severity.rank >= threshold])


# ----------------------------------------------------------------------
# --all-deployments: one flow build, reused across every deployment
# ----------------------------------------------------------------------


@dataclass(frozen=True)
class MergedFinding:
    """One finding after cross-deployment merge, with the set of deployments it
    holds in. ``deployments`` is sorted and never empty."""

    finding: Finding
    deployments: tuple


def _merge_across_deployments(
    per_deployment: Dict[str, List[Finding]],
) -> List[MergedFinding]:
    """Collapse findings identical across deployments into one row.

    Two findings are "the same finding, seen twice" when their analysis id,
    severity, subject and message match - the same key ``_dedup`` uses within a
    single run. This mirrors the data-race report's instance collapse: one thing
    to fix is one row, tagged with exactly where it holds, and a finding unique to
    a subset of deployments stays attributed to that subset. Deployments are
    walked in sorted order so the representative row and its evidence are stable.
    """
    order: List[tuple] = []
    representative: Dict[tuple, Finding] = {}
    where: Dict[tuple, Set[str]] = {}
    for deployment in sorted(per_deployment):
        for finding in per_deployment[deployment]:
            key = (finding.check, finding.severity, finding.subject, finding.message)
            if key not in representative:
                representative[key] = finding
                where[key] = set()
                order.append(key)
            where[key].add(deployment)
    return [
        MergedFinding(representative[key], tuple(sorted(where[key])))
        for key in order
    ]


def _attribution(deployments: tuple, total: int) -> str:
    """The parenthetical tag naming where a merged finding holds: ``all N
    deployments`` when it is common to every one, otherwise the listed subset
    (capped, like the data-race report caps its instance list)."""
    if total and len(deployments) == total:
        return f"all {total} deployments"
    return _capped(list(deployments))


def format_all_deployments_report(
    consolidated: List[Consolidated],
    raw_count: int,
    per_deployment: Dict[str, List[Finding]],
    skipped_deployments: List[str],
    analysis_skipped: List[str],
    ran: List[str],
    severity: Optional[str] = None,
) -> str:
    """One merged report over every analyzed deployment.

    Keeps the aggregate's group-by-analysis layout, but each row carries both its
    deployment attribution and its instance count (a group can span both), and a
    top summary block relates the deployments: how many were analyzed vs skipped,
    each one's finding count, and how much of the union is common to all versus
    deployment-specific.

    ``consolidated`` collapses the same issue on many instances of one component
    type into one row (composed with the cross-deployment merge); ``raw_count`` is
    the pre-consolidation merged-union size the instance lists expand to.

    ``severity`` is the --severity min-level filter (or None); it trims only the
    detail sections, never the rollup or the per-analysis index.
    """
    total = len(per_deployment)
    lines: List[str] = [
        "=" * 72,
        "F' Lint - unified topology analysis (all deployments)",
        "=" * 72,
        "",
    ]

    common = sum(1 for row in consolidated if len(row.deployments) == total)
    specific = len(consolidated) - common
    representatives = [row.finding for row in consolidated]
    union_split = _severity_split(_severity_counts(representatives))
    summary = (
        ("Deployments analyzed", str(total)),
        ("Deployments skipped", str(len(skipped_deployments))),
        ("Analyses run", str(len(ran))),
        (
            "Findings (merged union)",
            f"{len(consolidated)} issue(s) across {raw_count} instance(s)"
            f"   —   {union_split}",
        ),
        ("  common to all", str(common)),
        ("  deployment-specific", str(specific)),
    )
    width = max(len(label) for label, _ in summary)
    lines.extend(f"{label + ':':<{width + 2}} {value}" for label, value in summary)
    if severity:
        lines.append(f"(showing: {severity} and above)")
    lines.append("")

    # Per-deployment total finding counts (pre-merge, so each column is that
    # deployment's own picture), worst count first then by name. Each line adds
    # its own error count so the reader sees where the errors sit.
    lines.append("Findings per deployment:")
    lines.extend(
        f"  {name:32} {len(per_deployment[name])}"
        f"   ({_severity_counts(per_deployment[name])['error']} err)"
        for name in sorted(
            per_deployment, key=lambda n: (-len(per_deployment[n]), n)
        )
    )
    lines.append("")

    lines.extend(f"SKIPPED deployment {note}" for note in skipped_deployments)
    lines.extend(f"SKIPPED {note}" for note in analysis_skipped)
    if skipped_deployments or analysis_skipped:
        lines.append("")

    if not consolidated:
        lines.append("No findings.")
        lines.append("")
        return "\n".join(lines)

    lines.extend(rules.legend(f.code for f in representatives))
    lines.append("")

    described = _descriptions()
    counts = _counts_by_analysis(representatives)

    lines.append("Findings by analysis:")
    lines.extend(
        f"  {analysis:32} {_count_phrase(counts[analysis])}"
        for analysis in sorted(counts, key=lambda a: (-_group_rank(counts[a]), a))
    )
    lines.append("")

    # Only the detail is filtered by --severity; counts above stay full.
    floor = _severity_floor(severity)
    grouped: Dict[str, List[Consolidated]] = {}
    for row in consolidated:
        if row.finding.severity.rank < floor:
            continue
        grouped.setdefault(row.finding.check, []).append(row)

    for analysis in sorted(grouped, key=lambda a: (-_group_rank(counts[a]), a)):
        lines.append("-" * 72)
        header = analysis
        if analysis in described:
            header += f"   ({described[analysis]})"
        lines.append(header)
        lines.append("-" * 72)
        for row in sorted(
            grouped[analysis],
            key=lambda r: (-r.finding.severity.rank, r.subject),
        ):
            lines.extend(_render_row(row, total))
    return "\n".join(lines)


def _all_deployments_json(
    consolidated: List[Consolidated],
    skipped: List[str],
    ran: List[str],
    total: int,
    severity: Optional[str] = None,
) -> str:
    # summary is over the full consolidated union; only the findings array honors
    # --severity. Each row carries both its deployment scope and its instances.
    counts = _counts_by_analysis([row.finding for row in consolidated])
    floor = _severity_floor(severity)
    ranked = _rank_rows([r for r in consolidated if r.finding.severity.rank >= floor])
    return json.dumps(
        {
            "findings": [
                {
                    "analysis": row.finding.check,
                    "check": row.finding.check,
                    "code": row.finding.code,
                    "severity": row.finding.severity.value,
                    "subject": row.subject,
                    "message": row.finding.message,
                    "evidence": row.finding.evidence,
                    "category": row.finding.category,
                    # Deployment attribution: exactly the deployments this issue
                    # holds in, and whether that is every analyzed deployment.
                    "deployments": list(row.deployments),
                    "common_to_all": total > 0 and len(row.deployments) == total,
                    # Every instance this issue fires on, across those deployments.
                    "instances": [i for i in row.instances if i],
                    "instance_count": len(row.instances),
                }
                for row in ranked
            ],
            "deployments_analyzed": total,
            "skipped": skipped,
            "analyses_run": sorted(ran),
            "summary": {analysis: counts[analysis] for analysis in sorted(counts)},
        },
        indent=2,
    )


def run_all_deployments(args) -> int:
    """Analyze every discovered deployment, building the flow map once per shared
    build cache, and emit one merged, deployment-attributed report."""
    selected, error = _resolve_selection(args)
    if error is not None:
        return error

    try:
        sources = cli.discover_deployment_sources(args)
    except cli.CliError as e:
        return cli.report_error(e, args.verbose)
    if not sources:
        where = (getattr(args, "path", None) or Path.cwd())
        logger.error(f"No deployment topology was found under {where}.")
        return 1

    # Resolve each declaration to its already-built artifacts. We never build
    # here: --all-deployments works off what is generated and skips (with an INFO
    # note) any deployment that is not, so one un-built deployment does not stall
    # the whole sweep.
    resolved: List[tuple] = []  # (deployment name, artifacts)
    skipped_deployments: List[str] = []
    for source in sources:
        artifacts = cli.available_artifacts(source)
        if artifacts is None:
            logger.info(
                f"Skipping {source.topology_name}: no generated model under "
                f"{source.deployment_dir}"
            )
            skipped_deployments.append(
                f"{source.topology_name}: no generated model "
                f"(run fprime-util build in {source.deployment_dir})"
            )
            continue
        if not args.permissive and artifacts.compile_commands is None:
            logger.info(
                f"Skipping {source.topology_name}: no compile_commands.json under "
                f"{source.deployment_dir}"
            )
            skipped_deployments.append(
                f"{source.topology_name}: no compile_commands.json "
                f"(run fprime-util generate and build in {source.deployment_dir})"
            )
            continue
        resolved.append((source.topology_name, artifacts))

    # Group by the compile_commands the deployments share, so the expensive
    # libclang pass runs once per distinct build cache and is reused across every
    # deployment in the group. Permissive mode needs no compile_commands, so all
    # such deployments fall into one group with a trivial permissive flow.
    groups: Dict[str, List[tuple]] = {}
    for name, artifacts in resolved:
        key = str(artifacts.compile_commands) if artifacts.compile_commands else ""
        groups.setdefault(key, []).append((name, artifacts))

    per_deployment: Dict[str, List[Finding]] = {}
    # Instance -> component type across every deployment, so consolidation can map
    # a merged finding's instance to its FPP type without re-holding each graph.
    instance_types: Dict[str, object] = {}
    analysis_skipped: List[str] = []
    ran_ids: Set[str] = set()
    try:
        for members in groups.values():
            representative = members[0][1]
            shared = representative.compile_commands
            logger.info(
                f"Building C++ flow map for {len(members)} deployment(s) sharing "
                + (str(shared) if shared else "(no compile_commands; permissive)")
            )
            # allow_empty: a flow build that fails degrades to flow-dependent
            # analyses being skipped with a note, not the whole sweep failing.
            flow = cli.build_flow_from_artifacts(
                representative,
                jobs=getattr(args, "jobs", None),
                permissive=args.permissive,
                allow_empty=True,
            )
            for name, artifacts in members:
                graph = cli.build_graph_from_artifacts(artifacts, flow)
                instance_types.update(graph.instances)
                findings, skipped, ran = _collect_findings(graph, selected)
                per_deployment[name] = _dedup(findings)
                analysis_skipped.extend(skipped)
                ran_ids.update(ran)
    except UnresolvedFlowError as e:
        return cli.report_unresolved(e)
    except cli.CliError as e:
        return cli.report_error(e, args.verbose)

    merged = _merge_across_deployments(per_deployment)
    # Consolidate for display only: the same issue on many instances of one
    # component type is one row, composed with the cross-deployment merge. The
    # gate below still counts the raw merged union.
    type_graph = SimpleNamespace(instances=instance_types)
    consolidated = _consolidate_merged(merged, type_graph)
    ran = sorted(ran_ids)
    # Analysis-skip notes are identical across deployments that share a flow, so
    # dedup them for a readable summary.
    analysis_notes = sorted(set(analysis_skipped))

    # --severity trims the printed detail / JSON only; the gate below still counts
    # the full merged union.
    severity = getattr(args, "severity", None)
    report = format_all_deployments_report(
        consolidated,
        len(merged),
        per_deployment,
        skipped_deployments,
        analysis_notes,
        ran,
        severity,
    )
    if args.json:
        if args.output:
            cli.write_or_print(report, args.output)
        print(
            _all_deployments_json(
                consolidated,
                skipped_deployments + analysis_notes,
                ran,
                len(per_deployment),
                severity,
            )
        )
    else:
        cli.write_or_print(report, args.output)

    if args.fail_on == "never":
        return 0
    threshold = Severity(args.fail_on).rank
    # The gate counts the union across all deployments: one merged row per
    # distinct finding, whatever subset of deployments it appears in.
    return len([m for m in merged if m.finding.severity.rank >= threshold])


# ----------------------------------------------------------------------
# Dispatch
# ----------------------------------------------------------------------

# Top-level options that consume a following value; the argv pre-scan skips their
# value so it is never mistaken for a subcommand token.
_VALUE_OPTS = {
    "--deployment",
    "-j",
    "--jobs",
    "--fail-on",
    "--severity",
    "--select",
    "--output",
    "--explain",
}


def _explicit_subcommand(argv: List[str]) -> tuple:
    """The user's subcommand token and its index, or (None, -1).

    Scans past leading options (skipping the value of a value-taking option) to
    the first bare token. ``-h``/``--help`` before any bare token yields None so
    the top-level help is shown rather than an injected 'all' subcommand's.
    """
    i = 0
    while i < len(argv):
        token = argv[i]
        if token in ("-h", "--help"):
            return None, -1
        if token == "--":  # everything after is positional
            return (argv[i + 1], i + 1) if i + 1 < len(argv) else (None, -1)
        if token.startswith("-"):
            if "=" not in token and token in _VALUE_OPTS:
                i += 2
            else:
                i += 1
            continue
        return token, i
    return None, -1


def _wire_argcomplete(parser: argparse.ArgumentParser) -> None:
    """Enable shell completion when argcomplete is installed (a no-op otherwise)."""
    try:
        import argcomplete
    except ImportError:
        return
    argcomplete.autocomplete(parser)


def _run_deep_dive(name: str, argv: List[str]) -> int:
    module, description = DEEP_DIVES[name]
    parser = argparse.ArgumentParser(prog=f"fprime-lint {name}", description=description)
    module.add_cli_arguments(parser)
    _wire_argcomplete(parser)
    args = parser.parse_args(argv)
    cli.configure_logging(args.verbose)
    return module.run(args)


def _run_aggregate(argv: List[str]) -> int:
    parser = build_aggregate_parser()
    _wire_argcomplete(parser)
    args = parser.parse_args(argv)
    cli.configure_logging(args.verbose)
    return run_aggregate(args)


def main(argv: Optional[List[str]] = None) -> int:
    """Route to a deep-dive subcommand or the aggregate.

    ``fprime-lint <path>`` (no verb) and ``fprime-lint all <path>`` both run the
    aggregate; ``fprime-lint <verb> ...`` runs that analyzer's full output.
    """
    argv = list(sys.argv[1:] if argv is None else argv)
    name, index = _explicit_subcommand(argv)
    if name in SUBCOMMANDS:
        rest = argv[:index] + argv[index + 1 :]
        if name == "all":
            return _run_aggregate(rest)
        return _run_deep_dive(name, rest)
    # A bare token that is not a verb is the source path: run the aggregate over
    # the whole argv (its parser owns the path positional). Likewise for --help,
    # --list, or options with no path.
    return _run_aggregate(argv)


if __name__ == "__main__":
    sys.exit(main())
