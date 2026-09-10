#!/usr/bin/env python3
# PYTHON_ARGCOMPLETE_OK
"""Data-race triage for one F' topology.

The member data-race check on its own: every component member that two or more
real threads reach with at least one unsynchronized writer. There is no
dual-writer/torn-read split - both are unsynchronized shared state and the fix
is the same - so the report just shows *who* touches each member and, with
``--call-chains``, *how each thread gets there*: the full port call chain from
the thread's origin down to the accessing handler, exactly as the guarded-port
deadlock analysis traces a lock.

By default the same member on many instances of one component type is collapsed
to a single entry (many instances of one component with the same unguarded field
are one thing to fix); ``--per-instance`` shows each.
"""

import argparse
import json
import logging
import sys
from typing import Dict, List, Optional, Tuple

from . import cli
from .checks import DataRace, Finding, MemberAccess, _accessor_threads
from .port_flow import UnresolvedFlowError
from .topology_graph import (
    THREAD_ORIGIN_PREFIX,
    PortKey,
    Severity,
    TopologyGraph,
)

logger = logging.getLogger(__name__)


def _instance(subject: str) -> str:
    """The instance of a "<instance>.<member>" subject (instance may be dotted)."""
    return subject.rpartition(".")[0]


def _member(subject: str) -> str:
    return subject.rpartition(".")[2]


def _component(graph: TopologyGraph, subject: str) -> str:
    """The FPP component type behind a finding's instance, for de-duplication."""
    info = graph.instances.get(_instance(subject))
    return info.component_name if info else _instance(subject)


def _group_by_type(
    findings: List[Finding], graph: TopologyGraph
) -> Dict[Tuple[str, str], List[Finding]]:
    """(component type, member) -> the findings that share it across instances."""
    groups: Dict[Tuple[str, str], List[Finding]] = {}
    for finding in findings:
        key = (_component(graph, finding.subject), _member(finding.subject))
        groups.setdefault(key, []).append(finding)
    return groups


def _thread_label(thread: str) -> str:
    if thread.startswith(THREAD_ORIGIN_PREFIX):
        return thread[len(THREAD_ORIGIN_PREFIX) : -1]
    return thread


def _chain_lines(graph: TopologyGraph, instance: str, access: MemberAccess) -> List[str]:
    """Per thread, the port call chain from its origin down to this accessor -
    the same ``origin_call_path`` tracing the guarded-port deadlock analysis uses
    for a lock, but ending at the handler that touches the member."""
    out: List[str] = []
    for thread in sorted(access.threads):
        if not thread.startswith(THREAD_ORIGIN_PREFIX):
            continue
        label = _thread_label(thread)
        if thread == f"{THREAD_ORIGIN_PREFIX}{instance}>":
            label = "self"
        path = graph.origin_call_path(thread, PortKey(instance, access.port))
        if not path:
            out.append(f"        reached by {label}: (own thread, direct entry)")
            continue
        out.append(f"        reached by {label}:")
        out.extend(f"          {hop}" for hop in path)
    return out


def _accessor_lines(
    graph: TopologyGraph,
    instance: str,
    accesses: List[MemberAccess],
    call_chains: bool,
) -> List[str]:
    """Who accesses the member: writers then readers, each with its threads, and
    (unless suppressed) each thread's full call chain to the accessing port."""
    lines: List[str] = []
    for label, want_write in (("writers", True), ("readers", False)):
        group = sorted(
            (e for e in accesses if e.writes == want_write), key=lambda e: e.handler
        )
        if not group:
            continue
        lines.append(f"    {label}:")
        for access in group:
            lines.append(
                f"      {access.handler} [{access.kind}] - "
                f"{_accessor_threads(access.threads, instance)}"
            )
            if call_chains:
                lines.extend(_chain_lines(graph, instance, access))
    return lines


def _render(
    finding: Finding,
    instances: List[str],
    races: Dict[str, Tuple[str, List[MemberAccess]]],
    graph: TopologyGraph,
    call_chains: bool,
) -> List[str]:
    """One entry, under its component's section header. A single instance is
    named inline; many collapse to a count with the list below."""
    sev = finding.severity.value.upper()
    # Per-instance mode shows the full subject; a collapsed group shows the bare
    # member (the component is already the section header).
    name = finding.subject if not instances else _member(finding.subject)

    tags: List[str] = []
    if len(instances) == 1:
        tags.append(instances[0])
    elif len(instances) > 1:
        tags.append(f"{len(instances)} instances")
    paren = f"  ({', '.join(tags)})" if tags else ""

    out = [f"  [{sev}] {name}{paren}", f"    {finding.message}"]
    if len(instances) > 1:
        listed = ", ".join(instances[:8])
        if len(instances) > 8:
            listed += f", (+{len(instances) - 8} more)"
        out.append(f"    instances: {listed}")

    entry = races.get(finding.subject)
    if entry:
        inst_name, accesses = entry
        out.extend(_accessor_lines(graph, inst_name, accesses, call_chains))
    else:
        out.extend(f"    {item}" for item in finding.evidence)
    out.append("")
    return out


def format_report(
    findings: List[Finding],
    graph: TopologyGraph,
    per_instance: bool = False,
    call_chains: bool = False,
    races: Optional[Dict[str, Tuple[str, List[MemberAccess]]]] = None,
) -> str:
    """Group raced members by component; show who accesses each and how.

    ``races`` maps each subject to its accessors (for the who-accesses body and
    call chains); computed from the graph when not supplied."""
    if races is None:
        races = DataRace().races(graph)

    lines: List[str] = ["=" * 72, "Data Race Triage", "=" * 72, ""]
    lines.append(f"Component instances: {len(graph.instances)}")
    if per_instance:
        lines.append(f"  {len(findings)} raced member(s)")
    else:
        patterns = len(_group_by_type(findings, graph))
        lines.append(
            f"  {patterns} raced member(s) across {len(findings)} instance(s)"
        )
    lines.append("")

    if not findings:
        lines.append("No data races.")
        lines.append("")
        return "\n".join(lines)

    by_component: Dict[str, List[Finding]] = {}
    for finding in findings:
        by_component.setdefault(_component(graph, finding.subject), []).append(finding)

    for component in sorted(by_component):
        lines.append("-" * 72)
        lines.append(component)
        lines.append("-" * 72)
        group = by_component[component]
        if per_instance:
            for finding in sorted(group, key=lambda f: f.subject):
                lines.extend(_render(finding, [], races, graph, call_chains))
        else:
            by_member = _group_by_type(group, graph)
            for (_comp, _member_name), members in sorted(
                by_member.items(), key=lambda kv: kv[0][1]
            ):
                representative = min(members, key=lambda f: f.subject)
                instances = sorted(_instance(f.subject) for f in members)
                lines.extend(
                    _render(representative, instances, races, graph, call_chains)
                )
    return "\n".join(lines)


def add_cli_arguments(parser: argparse.ArgumentParser) -> None:
    """Register this analyzer's options on a parser (shared by the standalone
    CLI and the ``fprime-lint data-race`` subcommand)."""
    cli.add_topology_args(parser)
    cli.add_report_args(parser)
    parser.add_argument(
        "--instance",
        help="Only members whose instance path starts with this prefix",
    )
    parser.add_argument(
        "--per-instance",
        action="store_true",
        help="Do not collapse instances of one component type; show each",
    )
    parser.add_argument(
        "--no-call-chains",
        dest="call_chains",
        action="store_false",
        help="Suppress the per-thread call chains (shown by default): the full "
        "port call chain from every reaching thread's origin down to each accessor",
    )


def run(args) -> int:
    """Run the data-race triage from already-parsed arguments."""
    try:
        graph = cli.load_graph(args, cli.load_flow(args))
    except UnresolvedFlowError as e:
        return cli.report_unresolved(e)
    except cli.CliError as e:
        return cli.report_error(e, args.verbose)

    findings = DataRace().run(graph)
    if args.instance:
        findings = [f for f in findings if f.subject.startswith(args.instance)]

    cli.write_or_print(
        format_report(
            findings,
            graph,
            per_instance=args.per_instance,
            call_chains=args.call_chains,
        ),
        args.output,
    )

    if args.json:
        cli.write_or_print(
            json.dumps(
                {
                    "findings": [
                        {
                            "subject": f.subject,
                            "component": _component(graph, f.subject),
                            "severity": f.severity.value,
                            "message": f.message,
                            "evidence": f.evidence,
                        }
                        for f in findings
                    ]
                },
                indent=2,
            ),
            args.json,
        )

    if args.fail_on == "never":
        return 0
    threshold = Severity(args.fail_on).rank
    return len([f for f in findings if f.severity.rank >= threshold])


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Show member data races in an F' topology and who reaches them",
    )
    add_cli_arguments(parser)
    args = cli.parse_args(parser)
    cli.configure_logging(args.verbose)
    return run(args)


if __name__ == "__main__":
    sys.exit(main())
