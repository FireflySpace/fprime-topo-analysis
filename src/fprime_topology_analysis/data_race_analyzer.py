#!/usr/bin/env python3
# PYTHON_ARGCOMPLETE_OK
"""Data-race triage for one F' topology.

The member data-race check on its own, split by kind so each bucket can be
worked separately:

  dual-writer  two or more threads write the member with no lock - a write can
               be lost outright.
  torn-read    the writes are ordered, but an unsynchronized reader on another
               thread can observe a partially-written value. Harmless for a
               word-sized scalar; a spliced, invalid value for a multi-field
               member (a quaternion, a config struct).

Both are real bugs - the kind says only how it breaks, so lost-update cases can
be triaged apart from torn/stale reads. By default the same member on many
instances of one component type is collapsed to a single entry (many instances
of one component with the same unguarded field are one thing to fix);
--per-instance shows each.
"""

import argparse
import json
import logging
import sys
from typing import Dict, List, Set, Tuple

from . import cli
from .checks import DUAL_WRITER, TORN_READ, DataRace, Finding
from .port_flow import UnresolvedFlowError
from .topology_graph import Severity, TopologyGraph

logger = logging.getLogger(__name__)

KINDS = (DUAL_WRITER, TORN_READ)
KIND_BLURB = {
    DUAL_WRITER: "a write can be lost",
    TORN_READ: "a reader can see a partial/stale value",
}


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


def _render(finding: Finding, instances: List[str], component: str) -> List[str]:
    """One entry. ``instances`` empty -> per-instance mode (show the subject as
    is); otherwise a collapsed group named by component type."""
    head = f"  [{finding.severity.value.upper()}] "
    out: List[str]
    if not instances:
        out = [head + finding.subject, f"    {finding.message}"]
    else:
        out = [
            head + f"{component}::{_member(finding.subject)}  "
            f"({len(instances)} instance(s))",
            f"    {finding.message}",
        ]
        listed = ", ".join(instances[:8])
        if len(instances) > 8:
            listed += f", (+{len(instances) - 8} more)"
        out.append(f"    instances: {listed}")
    out.extend(f"      {item}" for item in finding.evidence)
    out.append("")
    return out


def format_report(
    findings: List[Finding],
    kinds: Set[str],
    graph: TopologyGraph,
    per_instance: bool = False,
) -> str:
    """Group by kind (most dangerous first), collapsing per-type by default."""
    by_kind = {kind: [f for f in findings if f.category == kind] for kind in KINDS}
    shown = [kind for kind in KINDS if kind in kinds]

    lines: List[str] = ["=" * 72, "Data Race Triage", "=" * 72, ""]
    lines.append(f"Component instances: {len(graph.instances)}")
    for kind in KINDS:
        count = len(by_kind[kind])
        if per_instance:
            lines.append(f"  {kind:12} ({KIND_BLURB[kind]}): {count}")
        else:
            patterns = len(_group_by_type(by_kind[kind], graph))
            lines.append(
                f"  {kind:12} ({KIND_BLURB[kind]}): "
                f"{patterns} pattern(s) across {count} instance(s)"
            )
    lines.append("")

    if not any(by_kind[kind] for kind in shown):
        lines.append("No data races in the selected kind(s).")
        lines.append("")
        return "\n".join(lines)

    for kind in shown:
        lines.append("-" * 72)
        lines.append(f"{kind}  -  {KIND_BLURB[kind]}")
        lines.append("-" * 72)
        if not by_kind[kind]:
            lines.append("  (none)")
            lines.append("")
            continue
        if per_instance:
            for finding in sorted(by_kind[kind], key=lambda f: f.subject):
                lines.extend(_render(finding, [], ""))
        else:
            groups = _group_by_type(by_kind[kind], graph)
            for (component, _member_name), group in sorted(groups.items()):
                representative = min(group, key=lambda f: f.subject)
                instances = sorted(_instance(f.subject) for f in group)
                lines.extend(_render(representative, instances, component))
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Triage member data races in an F' topology, split by kind",
        epilog=(
            f"Kinds: {DUAL_WRITER} ({KIND_BLURB[DUAL_WRITER]}); "
            f"{TORN_READ} ({KIND_BLURB[TORN_READ]})."
        ),
    )
    cli.add_topology_args(parser)
    cli.add_report_args(parser)
    parser.add_argument(
        "--kind",
        choices=KINDS,
        action="append",
        help="Show only this kind (repeatable; default: both)",
    )
    parser.add_argument(
        "--instance",
        help="Only members whose instance path starts with this prefix",
    )
    parser.add_argument(
        "--per-instance",
        action="store_true",
        help="Do not collapse instances of one component type; show each",
    )
    args = cli.parse_args(parser)
    cli.configure_logging(args.verbose)

    try:
        graph = cli.load_graph(args, cli.load_flow(args))
    except UnresolvedFlowError as e:
        return cli.report_unresolved(e)
    except cli.CliError as e:
        return cli.report_error(e, args.verbose)

    findings = DataRace().run(graph)
    if args.instance:
        findings = [f for f in findings if f.subject.startswith(args.instance)]
    kinds: Set[str] = set(args.kind) if args.kind else set(KINDS)
    # The report gets every finding so the summary always counts both kinds;
    # --kind only turns off *printing* a kind's entries, not counting it.
    cli.write_or_print(
        format_report(findings, kinds, graph, per_instance=args.per_instance),
        args.output,
    )
    shown = [f for f in findings if f.category in kinds]

    if args.json:
        cli.write_or_print(
            json.dumps(
                {
                    "findings": [
                        {
                            "subject": f.subject,
                            "component": _component(graph, f.subject),
                            "kind": f.category,
                            "severity": f.severity.value,
                            "message": f.message,
                            "evidence": f.evidence,
                        }
                        for f in shown
                    ]
                },
                indent=2,
            ),
            args.json,
        )

    if args.fail_on == "never":
        return 0
    threshold = Severity(args.fail_on).rank
    return len([f for f in shown if f.severity.rank >= threshold])


if __name__ == "__main__":
    sys.exit(main())
