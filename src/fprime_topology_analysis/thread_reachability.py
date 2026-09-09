#!/usr/bin/env python3
# PYTHON_ARGCOMPLETE_OK
"""What one thread of control does across an F' topology.

The dual of the per-component view: given a thread - an active/queued instance's
own thread (or, when the model has them, a task a component spawns) - report the
input ports it can invoke and the guarded-port mutexes it acquires, and therefore
may block waiting on. It reuses the shared topology graph and its thread-origin
propagation, so it agrees with the deadlock and priority analyses about which
thread reaches what.
"""

import argparse
import json
import logging
import sys
from typing import Dict, List, Set, Tuple

from . import cli
from .port_flow import UnresolvedFlowError
from .topology_graph import (
    DEFAULT_MAX_STATES,
    STOP,
    THREAD_ORIGIN_PREFIX,
    Hop,
    PortKey,
    SyncKind,
    TopologyGraph,
)

logger = logging.getLogger(__name__)


def _thread_body(origin: str) -> str:
    """The instance[:routine] inside a ``<thread:...>`` token."""
    return origin[len(THREAD_ORIGIN_PREFIX) : -1]


def _thread_label(origin: str) -> str:
    """A thread origin as shown in the report, without the wrapper."""
    return _thread_body(origin) if origin.startswith(THREAD_ORIGIN_PREFIX) else origin


def _all_thread_origins(graph: TopologyGraph) -> Set[str]:
    """Every real thread origin the graph attributes to some port."""
    graph.ensure_thread_origins()
    origins: Set[str] = set()
    for tokens in graph.port_threads.values():
        origins |= {t for t in tokens if t.startswith(THREAD_ORIGIN_PREFIX)}
    return origins


def _instance_of(body: str) -> str:
    """The instance an origin body belongs to, dropping any ``:routine`` suffix."""
    return body.split(":", 1)[0]


def _origins_for(graph: TopologyGraph, name: str) -> List[str]:
    """Thread origins belonging to instance ``name``.

    An active/queued instance runs ``<thread:name>``; a component that spawns
    Os::Task(s) also runs ``<thread:name:routine>`` for each - match both.

    ``name`` may be fully qualified (``top.udpDrv1``) or the bare instance name
    (``udpDrv1``). The qualified match is tried first so an exact name is never
    shadowed; only if nothing matches do we fall back to the bare last-segment
    name, which can span several instances (main disambiguates).
    """
    all_origins = _all_thread_origins(graph)
    matches = {
        o
        for o in all_origins
        if _thread_body(o) == name or _thread_body(o).startswith(name + ":")
    }
    info = graph.instances.get(name)
    if info is not None and info.is_own_thread:
        matches.add(f"{THREAD_ORIGIN_PREFIX}{name}>")
    if not matches:
        matches = {
            o
            for o in all_origins
            if _instance_of(_thread_body(o)).rpartition(".")[2] == name
        }
    return sorted(matches)


def _reached_ports(
    graph: TopologyGraph, origin: str
) -> Dict[str, List[Tuple[str, str]]]:
    """Input ports this origin can invoke, grouped by target instance."""
    reached: Dict[str, List[Tuple[str, str]]] = {}
    for name, info in graph.instances.items():
        for port, kinds in info.input_ports.items():
            if origin in graph.threads_reaching(PortKey(name, port)):
                kind = "/".join(sorted(str(k) for k in kinds))
                reached.setdefault(name, []).append((port, kind))
    return reached


def _acquired_mutexes(
    graph: TopologyGraph, origin: str, budget: List[int]
) -> Dict[str, Tuple[List[str], int]]:
    """Guarded-component instances this origin's chains lock, with a witness.

    Same lock policy as the deadlock analyzer: a guarded hop takes the target's
    mutex and descends with it held, a sync hop descends unchanged, an async hop
    ends the chain (the caller's locks are released before the message runs).
    """
    acquired: Dict[str, Tuple[List[str], int]] = {}

    def record(instance: str, path: List[str], depth: int) -> None:
        prev = acquired.get(instance)
        if prev is None or len(path) < len(prev[0]):
            acquired[instance] = (list(path), depth)

    def on_hop(hop: Hop):
        held: Tuple[str, ...] = hop.state
        if hop.kind == SyncKind.ASYNC:
            return STOP
        if hop.kind == SyncKind.SYNC:
            return held
        if hop.dest.instance in held:
            return STOP  # re-entry; the deadlock analysis reports that
        record(hop.dest.instance, hop.path, len(held))
        return (*held, hop.dest.instance)

    for start, kind in graph.origin_seeds(origin):
        held0: Tuple[str, ...] = ()
        if kind == SyncKind.GUARDED:
            # The thread enters a guarded port directly, taking its mutex first.
            held0 = (start.instance,)
            record(start.instance, [f"{start} [guarded entry]"], 0)
        graph.walk_chains(
            start,
            kind,
            on_hop,
            initial_state=held0,
            state_key=frozenset,
            budget=budget,
        )
    return acquired


def _contenders(graph: TopologyGraph, instance: str, own: Set[str]) -> List[str]:
    """Other threads that also take ``instance``'s mutex (enter a guarded port)."""
    info = graph.instances.get(instance)
    if info is None:
        return []
    threads: Set[str] = set()
    for port in info.guarded_entries():
        threads |= graph.threads_reaching(PortKey(instance, port))
    return sorted(
        _thread_label(t)
        for t in threads
        if t.startswith(THREAD_ORIGIN_PREFIX) and t not in own
    )


def analyze_thread(graph: TopologyGraph, origins: List[str]) -> dict:
    """Reach and lock behavior of one thread (its set of origins)."""
    budget = [DEFAULT_MAX_STATES]
    own = set(origins)
    entries: Set[str] = set()
    reaches: Dict[str, Set[Tuple[str, str]]] = {}
    mutexes: Dict[str, Tuple[List[str], int]] = {}

    for origin in origins:
        for start, kind in graph.origin_seeds(origin):
            entries.add(f"{start} [{kind}]")
        for instance, ports in _reached_ports(graph, origin).items():
            reaches.setdefault(instance, set()).update(ports)
        for instance, (path, depth) in _acquired_mutexes(graph, origin, budget).items():
            prev = mutexes.get(instance)
            if prev is None or len(path) < len(prev[0]):
                mutexes[instance] = (path, depth)

    return {
        "threads": sorted(_thread_label(o) for o in origins),
        "entries": sorted(entries),
        "reaches": {
            instance: [list(p) for p in sorted(ports)]
            for instance, ports in sorted(reaches.items())
        },
        "mutexes": {
            instance: {
                "depth": depth,
                "witness": witness,
                "also_taken_by": _contenders(graph, instance, own),
            }
            for instance, (witness, depth) in sorted(mutexes.items())
        },
    }


def format_report(result: dict) -> str:
    lines: List[str] = []
    bar = "=" * 72
    lines += [bar, f"Thread reachability: {', '.join(result['threads'])}", bar, ""]

    lines.append("Entry points (where this thread starts):")
    lines += [f"  {e}" for e in result["entries"]] if result["entries"] else ["  (none)"]
    lines.append("")

    lines.append("Calls into (input ports this thread can invoke):")
    if not result["reaches"]:
        lines.append("  (none)")
    for instance, ports in result["reaches"].items():
        lines.append(f"  {instance}:")
        lines += [f"    {port} [{kind}]" for port, kind in ports]
    lines.append("")

    lines.append("Guarded mutexes acquired (may block waiting on these):")
    if not result["mutexes"]:
        lines.append("  (none)")
    for instance, info in result["mutexes"].items():
        lines.append(f"  {instance}  (nesting depth {info['depth']})")
        lines += [f"      {hop}" for hop in info["witness"]]
        contenders = info["also_taken_by"]
        lines.append(
            f"    also taken by: {', '.join(contenders)}"
            if contenders
            else "    (no other thread takes this mutex)"
        )
    lines.append("")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Report what one thread of control does across an F' topology: the "
            "ports it calls into and the guarded-port mutexes it acquires (so, "
            "may block waiting on)."
        ),
        epilog="Requires FPRIME_ENABLE_JSON_MODEL_GENERATION in CMakeLists.txt",
    )
    cli.add_topology_args(parser)
    cli.add_report_args(parser)
    thread_arg = parser.add_argument(
        "--thread",
        metavar="NAME",
        help=(
            "Instance whose thread to analyze: an active/queued instance, or a "
            "component that spawns an Os::Task"
        ),
    )
    # Read by argcomplete (see cli.parse_args); harmless when it is absent.
    thread_arg.completer = cli.complete_thread
    parser.add_argument(
        "--list-threads",
        action="store_true",
        help="List every thread origin in the topology and exit",
    )
    args = cli.parse_args(parser)
    cli.configure_logging(args.verbose)

    try:
        graph = cli.load_graph(args, cli.load_flow(args))
    except UnresolvedFlowError as e:
        return cli.report_unresolved(e)
    except cli.CliError as e:
        return cli.report_error(e, args.verbose)

    if args.list_threads:
        threads = sorted(_thread_label(o) for o in _all_thread_origins(graph))
        cli.write_or_print("\n".join(threads) or "(no threads found)", args.output)
        return 0

    if not args.thread:
        logger.error("Pass --thread NAME (or --list-threads to discover names).")
        return 1

    origins = _origins_for(graph, args.thread)
    if not origins:
        logger.error(
            f"No thread origin for '{args.thread}'. It may be passive (it runs on "
            f"its caller's thread). Use --list-threads to see available threads."
        )
        return 1

    instances = sorted({_instance_of(_thread_body(o)) for o in origins})
    if len(instances) > 1:
        # A bare name matched several qualified instances; make the user pick one.
        logger.error(
            f"'{args.thread}' is ambiguous - it matches "
            f"{', '.join(instances)}. Pass the qualified name."
        )
        return 1

    result = analyze_thread(graph, origins)
    cli.write_or_print(format_report(result), args.output)
    if args.json:
        cli.write_or_print(json.dumps(result, indent=2), args.json)
    return 0


if __name__ == "__main__":
    sys.exit(main())
