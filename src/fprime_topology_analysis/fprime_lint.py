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
from typing import Callable, Dict, List, Optional, Set

from . import (
    assert_analyzer,
    async_queue_analyzer,
    cli,
    data_race_analyzer,
    guarded_port_analyzer,
    topology_checks,
)
from .checks import CHECKS, Finding, run_checks
from .port_flow import UnresolvedFlowError
from .topology_graph import Severity, TopologyGraph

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
                    f"while holding {edge.holder}, locks {edge.acquired}"
                    for edge in finding.edges
                ],
                category=str(finding.kind),
            )
        )
    return out


def _async_queue_findings(graph: TopologyGraph) -> List[Finding]:
    """Async-queue priority hazards, mapped into the uniform Finding shape.

    Two hazards carry over: a producer thread that outranks the queue's drain
    thread (an inversion), and work re-queued onto its own queue at a lower
    priority. The full producer/consumer table stays in the deep-dive. An active
    producer outranking the drain is the clear inversion (warning); a queued
    producer outranking is softer (info); the many green/unknown-context rows are
    left to the deep-dive to keep the aggregate high-signal.
    """
    aq = async_queue_analyzer
    out: List[Finding] = []
    # No rate model: the aggregate reports structure, not fill times.
    for row in aq.analyze(graph, {}):
        for group in row.inbound_ports:
            for producer in group.producers:
                _severity, emoji = aq.classify_priority_relation(
                    producer.thread_kind,
                    producer.thread_priority,
                    row.drain_thread_priority,
                    producer.emit_context,
                )
                if emoji == aq.EMOJI_STATUS_ERROR:
                    severity = Severity.WARNING
                elif emoji == aq.EMOJI_STATUS_WARNING:
                    severity = Severity.INFO
                else:
                    continue  # green or context-uncertain: deep-dive territory
                prio = (
                    f" priority {producer.thread_priority}"
                    if producer.thread_priority is not None
                    else ""
                )
                drain = (
                    f"priority {row.drain_thread_priority}"
                    if row.drain_thread_priority is not None
                    else "unknown priority"
                )
                out.append(
                    Finding(
                        check="async-queue",
                        severity=severity,
                        subject=f"{row.destination}.{group.destination_port}",
                        message=(
                            f"{producer.source} ({producer.thread_kind}{prio}) feeds "
                            f"this queue, whose drain thread is {drain}. A higher-"
                            f"priority producer can outrun the drain."
                        ),
                        category="priority-inversion",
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
            category="requeue-drop",
        )
        for drop in aq.find_requeue_drops(graph)
    )
    return out


def _assert_findings(graph: TopologyGraph) -> List[Finding]:
    """Input-tainted assert findings, mapped into the uniform Finding shape."""
    out: List[Finding] = []
    for finding in assert_analyzer.analyze(graph):
        evidence = [f"{finding.cond}  ({finding.file}:{finding.line})"]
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


def format_aggregate_report(
    findings: List[Finding],
    skipped: List[str],
    ran: List[str],
    graph: TopologyGraph,
) -> str:
    """One ranked, grouped report over the union of every analysis run."""
    lines: List[str] = ["=" * 72, "F' Lint - unified topology analysis", "=" * 72, ""]

    flow_lookups = graph.flow.stats_precise + graph.flow.stats_conservative
    flow_summary = (
        f"{graph.flow.stats_precise}/{flow_lookups}"
        if flow_lookups
        else ("not available" if graph.flow.is_empty else "not required")
    )
    if graph.flow.stats_conservative:
        flow_summary += f" ({graph.flow.stats_conservative} conservative)"

    summary = (
        ("Component instances", str(len(graph.instances))),
        ("C++ handlers resolved", flow_summary),
        ("Analyses run", str(len(ran))),
        ("Findings", str(len(findings))),
    )
    width = max(len(label) for label, _ in summary)
    lines.extend(f"{label + ':':<{width + 2}} {value}" for label, value in summary)
    lines.append("")

    lines.extend(f"SKIPPED {note}" for note in skipped)
    if skipped:
        lines.append("")

    if not findings:
        lines.append("No findings.")
        lines.append("")
        return "\n".join(lines)

    described = _descriptions()
    counts = _counts_by_analysis(findings)

    # Per-analysis summary, worst-first, so the reader sees where the weight is.
    lines.append("Findings by analysis:")
    lines.extend(
        f"  {analysis:32} {_count_phrase(counts[analysis])}"
        for analysis in sorted(counts, key=lambda a: (-_group_rank(counts[a]), a))
    )
    lines.append("")

    # Detail sections, grouped by analysis, groups ordered worst-first.
    grouped: Dict[str, List[Finding]] = {}
    for finding in findings:
        grouped.setdefault(finding.check, []).append(finding)

    for analysis in sorted(
        grouped, key=lambda a: (-_group_rank(counts[a]), a)
    ):
        lines.append("-" * 72)
        header = analysis
        if analysis in described:
            header += f"   ({described[analysis]})"
        lines.append(header)
        lines.append("-" * 72)
        for finding in sorted(
            grouped[analysis], key=lambda f: (-f.severity.rank, f.subject)
        ):
            lines.append(f"  [{finding.severity.value.upper()}] {finding.subject}")
            lines.append(f"    {finding.message}")
            lines.extend(f"      {item}" for item in finding.evidence)
            lines.append("")
    return "\n".join(lines)


def _group_rank(bucket: Dict[str, int]) -> int:
    """The worst severity present in a per-analysis count bucket."""
    for rank, name in ((2, "error"), (1, "warning"), (0, "info")):
        if bucket[name]:
            return rank
    return -1


def _aggregate_json(
    findings: List[Finding], skipped: List[str], ran: List[str]
) -> str:
    counts = _counts_by_analysis(findings)
    return json.dumps(
        {
            "findings": [
                {
                    # Both keys carry the analysis id, so a consumer can key on
                    # whichever it expects.
                    "analysis": finding.check,
                    "check": finding.check,
                    "severity": finding.severity.value,
                    "subject": finding.subject,
                    "message": finding.message,
                    "evidence": finding.evidence,
                    "category": finding.category,
                }
                for finding in _rank(findings)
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
        "--select",
        metavar="IDS",
        help="Comma-separated analysis ids to run (default: all); see --list",
    )
    parser.add_argument(
        "--list",
        action="store_true",
        help="List the available analyses and subcommands, then exit",
    )
    return parser


def run_aggregate(args) -> int:
    """Run every selected analysis over one graph and emit one merged report."""
    if getattr(args, "list", False):
        _print_analyses()
        return 0

    check_ids = _check_ids()
    all_ids = check_ids | _adapter_ids()

    selected: Optional[Set[str]] = (
        set(args.select.split(",")) if args.select else None
    )
    if selected is not None:
        unknown = selected - all_ids
        if unknown:
            logger.error(f"Unknown analysis id(s): {', '.join(sorted(unknown))}")
            return 1

    try:
        # allow_empty: with no C++ flow, flow-dependent analyses are skipped with
        # a note rather than refused - the aggregate is the "run everything" door.
        graph = cli.load_graph(args, cli.load_flow(args, allow_empty=True))
    except UnresolvedFlowError as e:
        return cli.report_unresolved(e)
    except cli.CliError as e:
        return cli.report_error(e, args.verbose)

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

    findings = _dedup(findings)

    report = format_aggregate_report(findings, skipped, ran, graph)
    if args.json:
        # JSON is the requested product; keep stdout clean for piping and send
        # the text report to --output only when one was given.
        if args.output:
            cli.write_or_print(report, args.output)
        print(_aggregate_json(findings, skipped, ran))
    else:
        cli.write_or_print(report, args.output)

    if args.fail_on == "never":
        return 0
    threshold = Severity(args.fail_on).rank
    return len([f for f in findings if f.severity.rank >= threshold])


# ----------------------------------------------------------------------
# Dispatch
# ----------------------------------------------------------------------

# Top-level options that consume a following value; the argv pre-scan skips their
# value so it is never mistaken for a subcommand token.
_VALUE_OPTS = {"--deployment", "-j", "--jobs", "--fail-on", "--select", "--output"}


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
