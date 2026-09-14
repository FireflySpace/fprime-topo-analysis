#!/usr/bin/env python3
# PYTHON_ARGCOMPLETE_OK
"""Input-tainted assert reachability for one F' topology.

In F' a tripped ``FW_ASSERT`` calls the assert hook, which on flight hardware is
a FATAL and a reboot. So an assert whose condition an *external input* can
falsify is not a correctness bug but an availability (DoS) hazard: a crafted
command, a malformed frame, or an out-of-range parameter reboots the vehicle.

This tool joins two facts. The C++ extractor (``component_call_graph.py``)
records, per handler, the ``FW_ASSERT`` sites whose condition an external input
can falsify, decided on resolved clang declarations and types (not identifier
text): a use of a handler parameter or a value derived from one, a buffer
*payload* read, or a ``paramGet_<NAME>`` result. A buffer *metadata* accessor
(``getData()``/``getSize()``/``getContext()``) is FSW-set, not attacker payload,
so it does not taint. Each assert carries a resolved ``source``. The topology
graph says how that handler is reached. Each assert is then classified by *how*
the input arrives:

* **cmd** - the handler is a command (entry ``cmd:<MNEMONIC>``). An operator can
  trip it, but only over an authenticated command link, so it is a warning.
* **ByteStream** - a payload read (or a tainted value on a buffer-typed port).
  When the port is reachable from an external-facing producer (a deframer,
  byte-stream driver, or com stub), an *unauthenticated* attacker can trip it,
  so it is ranked highest (error).
* **param** - the condition depends on a ``paramGet_<NAME>`` result (a
  ground-set, authenticated FSW parameter).
* **input** - any other reached input port carrying a tainted value.

Findings are ranked unauthenticated-first, each with the component, handler,
file:line, condition, taint source, and the threads that reach it.

The taint is decl/type based, so a struct field that merely shares a
parameter's name does not match, and buffer metadata accessors are separated
from payload reads. Dataflow through locals is followed one derivation at a time
(a local initialized from - or deserialized out of - a tainted value inherits
its taint); an assert whose taint only arrives through an unmodelled path is
still missed, the safe direction (under-report, never a false FATAL claim).
"""

import argparse
import json
import logging
import sys
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from . import cli, rules
from .checks import Check
from .port_flow import UnresolvedFlowError
from .topology_graph import (
    THREAD_ORIGIN_PREFIX,
    PortKey,
    Severity,
    TopologyGraph,
)

logger = logging.getLogger(__name__)

# Taint sources, ranked unauthenticated-first for the report.
SOURCE_BYTESTREAM = "ByteStream"
SOURCE_CMD = "cmd"
SOURCE_PARAM = "param"
SOURCE_INPUT = "input"
SOURCE_ORDER = {SOURCE_BYTESTREAM: 0, SOURCE_CMD: 1, SOURCE_PARAM: 2, SOURCE_INPUT: 3}

# The stable rule code per taint source; the source class is the headline signal.
SOURCE_CODE = {
    SOURCE_BYTESTREAM: rules.FTA_ASSERT_BYTESTREAM,
    SOURCE_CMD: rules.FTA_ASSERT_CMD,
    SOURCE_PARAM: rules.FTA_ASSERT_PARAM,
    SOURCE_INPUT: rules.FTA_ASSERT_INPUT,
}


def code_for(source: str) -> str:
    """The FTA rule code for a taint source."""
    return SOURCE_CODE[source]

# FPP port-type substrings that carry byte-stream / buffer payloads. Matched on
# the type name (Fw.BufferSend, Drv.ByteStreamData, Fw.Com, Fw.ComBuffer, ...).
# "Com" does not match the command port type "Fw.Cmd", which is classified as a
# command by its entry anyway.
BYTE_STREAM_PORT_TYPES = ("ByteStream", "Buffer", "Com")

# Instance/component name substrings that mark an external-facing ingress - a
# device or link an unauthenticated attacker can drive. Kept specific: "driver"
# alone is excluded because rateGroupDriver and friends are not ingress.
EXTERNAL_FACING_HINTS = (
    "deframer",
    "framer",
    "bytestream",
    "comstub",
    "comm",
    "uart",
    "tcp",
    "udp",
    "socket",
    "serial",
    "uplink",
    "radio",
    "i2c",
    "spi",
)


@dataclass
class AssertFinding:
    """One input-tainted assert site on one instance, with its exposure."""

    instance: str
    component: str  # FPP component type, for grouping across instances
    handler: str  # flow entry: cmd:<MNEMONIC> or the input port name
    port: str  # the input port the handler runs behind
    file: str
    line: int
    cond: str
    source: str  # one of SOURCE_*
    severity: Severity
    # Real thread origins (labels, wrapper stripped) that reach the port.
    reaching: List[str] = field(default_factory=list)
    # External-facing driver labels reaching the port, when any.
    external: List[str] = field(default_factory=list)
    # The handler parameters the condition references (the taint).
    params: List[str] = field(default_factory=list)


# ----------------------------------------------------------------------
# Classification
# ----------------------------------------------------------------------


def _thread_label(origin: str) -> str:
    """A thread origin as shown in the report, without the <thread:...> wrap."""
    if origin.startswith(THREAD_ORIGIN_PREFIX):
        return origin[len(THREAD_ORIGIN_PREFIX) : -1]
    return origin


def is_external_facing(instance: str, component: str) -> bool:
    """Whether an instance is a device/link an unauthenticated attacker drives.

    A name/type heuristic, as the topology cannot say which driver faces the
    outside world. Matches the bare instance name and the component type.
    """
    text = f"{instance.rpartition('.')[2]} {component}".lower()
    return any(hint in text for hint in EXTERNAL_FACING_HINTS)


def classify_source(info, port: str, entry: str, resolved: Optional[str] = None) -> str:
    """The taint source for one input-tainted assert site.

    A command handler's assert is a command (authenticated link) whatever the
    condition depends on. Otherwise the extractor's resolved condition source is
    authoritative: a byte-stream payload read, or a paramGet_<NAME> result. A
    plain tainted input value is byte-stream when it arrives on a buffer-typed
    port, else generic input. ``resolved`` is None only for a text-fallback
    assert (an older/opaque extraction), which degrades to the port-type rule."""
    if entry.startswith("cmd:"):
        return SOURCE_CMD
    if resolved == "bytestream":
        return SOURCE_BYTESTREAM
    if resolved == "param":
        return SOURCE_PARAM
    port_type = info.port_types.get(port, "")
    if any(sub in port_type for sub in BYTE_STREAM_PORT_TYPES):
        return SOURCE_BYTESTREAM
    return SOURCE_INPUT


def severity_for(source: str, external: List[str]) -> Severity:
    """Rank a finding: unauthenticated byte-stream reach is the worst case.

    An externally-reachable byte-stream assert is an unauthenticated reboot, so
    it is an error. A command assert needs an authenticated link (warning). Any
    other tainted input is a warning when it traces to an external driver, else
    informational.
    """
    if source == SOURCE_BYTESTREAM:
        return Severity.ERROR if external else Severity.WARNING
    if source in (SOURCE_CMD, SOURCE_PARAM):
        return Severity.WARNING
    return Severity.WARNING if external else Severity.INFO


def _external_origins(graph: TopologyGraph, instance: str, port: str) -> List[str]:
    """External-facing driver labels whose thread reaches this input port."""
    external = set()
    for origin in graph.threads_reaching(PortKey(instance, port)):
        if not origin.startswith(THREAD_ORIGIN_PREFIX):
            continue
        body = origin[len(THREAD_ORIGIN_PREFIX) : -1]
        source_instance = body.split(":", 1)[0]
        source_info = graph.instances.get(source_instance)
        component = source_info.component_name if source_info is not None else ""
        if is_external_facing(source_instance, component):
            external.add(_thread_label(origin))
    return sorted(external)


def _reaching_labels(graph: TopologyGraph, instance: str, port: str) -> List[str]:
    """Real thread origins (labels) that can invoke this input port."""
    return sorted(
        _thread_label(origin)
        for origin in graph.threads_reaching(PortKey(instance, port))
        if origin.startswith(THREAD_ORIGIN_PREFIX)
    )


def analyze(graph: TopologyGraph) -> List[AssertFinding]:
    """Every input-tainted assert in the topology, classified by exposure."""
    findings: List[AssertFinding] = []
    for name, info in sorted(graph.instances.items()):
        component = info.component_name
        seen: set = set()
        for port, entry, _kind in Check.handlers(info):
            # A port that is both sync and guarded yields the same entry twice;
            # the assert facet is per entry, so classify each entry once.
            if (port, entry) in seen:
                continue
            seen.add((port, entry))

            asserts = graph.flow.facet(component, entry, "input_asserts")
            if not asserts:
                continue

            external = _external_origins(graph, name, port)
            reaching = _reaching_labels(graph, name, port)
            for site in asserts:
                source = classify_source(info, port, entry, site.get("source"))
                findings.append(
                    AssertFinding(
                        instance=name,
                        component=component,
                        handler=entry,
                        port=port,
                        file=site.get("file", ""),
                        line=int(site.get("line", 0)),
                        cond=site.get("cond", ""),
                        source=source,
                        severity=severity_for(source, external),
                        reaching=reaching,
                        external=external,
                        params=list(site.get("params", [])),
                    )
                )
    return findings


# ----------------------------------------------------------------------
# Reporting
# ----------------------------------------------------------------------

_GroupKey = Tuple[str, str, str, int, str]  # component, source, handler, line, cond


def _max_severity(findings: List[AssertFinding]) -> Severity:
    """The worst severity in a group (Severity is not directly orderable)."""
    return max((f.severity for f in findings), key=lambda s: s.rank)


def _group(
    findings: List[AssertFinding], per_instance: bool = False
) -> Dict[_GroupKey, List[AssertFinding]]:
    """Collapse the same assert across instances of one component type.

    In per-instance mode the instance is part of the key, so nothing collapses
    and each instance's site is shown on its own.
    """
    groups: Dict[_GroupKey, List[AssertFinding]] = {}
    for finding in findings:
        key = (
            finding.component,
            finding.source,
            finding.handler,
            finding.line,
            finding.cond + ("\x00" + finding.instance if per_instance else ""),
        )
        groups.setdefault(key, []).append(finding)
    return groups


def taint_line(finding: AssertFinding) -> str:
    args = ", ".join(finding.params) if finding.params else "(argument)"
    kinds = {
        SOURCE_CMD: "command argument",
        SOURCE_BYTESTREAM: "byte-stream/buffer argument",
        SOURCE_PARAM: "parameter",
        SOURCE_INPUT: "input argument",
    }
    return f"taint: {kinds[finding.source]} {args}"


def source_line(group: List[AssertFinding]) -> str:
    """The taint-source line - the headline signal, foregrounded over the thread:
    a byte-stream reachable from an external producer is an unauthenticated reboot,
    the worst case."""
    source = group[0].source
    external = sorted({label for f in group for label in f.external})
    if source == SOURCE_CMD:
        return "source: command (authenticated)"
    if source == SOURCE_BYTESTREAM:
        if external:
            return f"source: ByteStream (unauth)  via {', '.join(external)}"
        return "source: ByteStream (external producer not identified)"
    if source == SOURCE_PARAM:
        return "source: parameter (authenticated)"
    if external:
        return f"source: input  via {', '.join(external)}"
    return "source: input (internal only)"


def _render_group(
    group: List[AssertFinding], per_instance: bool
) -> List[str]:
    """One terse entry under its component section: the assert wrapped as an
    FW_ASSERT, then the taint source (foregrounded), taint, and reaching threads
    (secondary detail)."""
    representative = group[0]
    severity = _max_severity(group).value.upper()
    code = code_for(representative.source)
    instances = sorted({f.instance for f in group})

    if per_instance:
        tag = representative.instance
    elif len(instances) == 1:
        tag = instances[0]
    else:
        tag = f"{len(instances)} instances"

    out = [
        "  " + rules.headline(severity, code, representative.handler, f"({tag})"),
        f"    FW_ASSERT({representative.cond})  {representative.file}:{representative.line}",
        f"    {source_line(group)}",
        f"    {taint_line(representative)}",
    ]
    if not per_instance and len(instances) > 1:
        listed = ", ".join(instances[:8])
        if len(instances) > 8:
            listed += f", (+{len(instances) - 8} more)"
        out.append(f"    instances: {listed}")

    reaching = sorted({label for f in group for label in f.reaching})
    out.append(
        f"    reachable from: {', '.join(reaching)}"
        if reaching
        else "    reachable from: (no attributed thread)"
    )
    out.append("")
    return out


def format_report(
    findings: List[AssertFinding],
    graph: Optional[TopologyGraph] = None,
    per_instance: bool = False,
) -> str:
    """Group input-tainted asserts by component type, ranked by exposure."""
    lines: List[str] = [
        "=" * 72,
        "Input-Tainted Assert Reachability",
        "=" * 72,
        "",
    ]
    instance_count = len(getattr(graph, "instances", {}) or {})
    lines.append(f"Component instances: {instance_count}")

    groups = _group(findings, per_instance)
    affected = sorted({f.instance for f in findings})
    lines.append(
        f"  {len(groups)} input-tainted assert(s) across "
        f"{len(affected)} instance(s)"
    )
    lines.append("")

    if not findings:
        lines.append("No input-tainted asserts reachable from external input.")
        lines.append("")
        return "\n".join(lines)

    lines.extend(rules.legend(code_for(f.source) for f in findings))
    lines.append("")

    # Rank: worst severity first, then unauthenticated sources first.
    def group_sort_key(item: Tuple[_GroupKey, List[AssertFinding]]):
        (component, source, handler, line, _cond), members = item
        severity = _max_severity(members)
        return (-severity.rank, SOURCE_ORDER[source], component, handler, line)

    by_component: Dict[str, List[Tuple[_GroupKey, List[AssertFinding]]]] = {}
    for key, members in groups.items():
        by_component.setdefault(key[0], []).append((key, members))

    for component in sorted(by_component):
        lines.append("-" * 72)
        lines.append(component)
        lines.append("-" * 72)
        for _key, members in sorted(by_component[component], key=group_sort_key):
            lines.extend(_render_group(members, per_instance))
    return "\n".join(lines)


def to_json(findings: List[AssertFinding]) -> str:
    return json.dumps(
        {
            "findings": [
                {
                    "instance": f.instance,
                    "component": f.component,
                    "code": code_for(f.source),
                    "handler": f.handler,
                    "port": f.port,
                    "file": f.file,
                    "line": f.line,
                    "condition": f.cond,
                    "source": f.source,
                    "severity": f.severity.value,
                    "reaching": f.reaching,
                    "external": f.external,
                    "params": f.params,
                }
                for f in sorted(
                    findings,
                    key=lambda f: (
                        -f.severity.rank,
                        SOURCE_ORDER[f.source],
                        f.instance,
                        f.handler,
                        f.line,
                    ),
                )
            ]
        },
        indent=2,
    )


def add_cli_arguments(parser: argparse.ArgumentParser) -> None:
    """Register this analyzer's options on a parser (shared by the standalone
    CLI and the ``fprime-lint assert`` subcommand)."""
    cli.add_topology_args(parser)
    cli.add_report_args(parser)
    parser.add_argument(
        "--instance",
        help="Only asserts whose instance path starts with this prefix",
    )
    parser.add_argument(
        "--per-instance",
        action="store_true",
        help="Do not collapse instances of one component type; show each",
    )


def run(args) -> int:
    """Run the input-tainted assert analysis from already-parsed arguments."""
    try:
        graph = cli.load_graph(args, cli.load_flow(args))
        findings = analyze(graph)
    except UnresolvedFlowError as e:
        return cli.report_unresolved(e)
    except cli.CliError as e:
        return cli.report_error(e, args.verbose)

    if args.instance:
        findings = [f for f in findings if f.instance.startswith(args.instance)]

    cli.write_or_print(
        format_report(findings, graph, per_instance=args.per_instance),
        args.output,
    )
    if args.json:
        cli.write_or_print(to_json(findings), args.json)

    if args.fail_on == "never":
        return 0
    threshold = Severity(args.fail_on).rank
    return len([f for f in findings if f.severity.rank >= threshold])


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Find FW_ASSERT sites whose condition depends on external input "
            "(command args, parameters, byte-stream/buffer data) and are "
            "reachable from an external source - an availability (DoS) hazard, "
            "since a tripped assert reboots the FSW."
        ),
        epilog="Requires FPRIME_ENABLE_JSON_MODEL_GENERATION in CMakeLists.txt",
    )
    add_cli_arguments(parser)
    args = cli.parse_args(parser)
    cli.configure_logging(args.verbose)
    return run(args)


if __name__ == "__main__":
    sys.exit(main())
