#!/usr/bin/env python3
"""
Topology checks - one registry of analyses over the shared graph

Each check is policy over the tagged topology graph and the C++ flow map. They
share the graph's traversal, its dispatch tagging and its thread-origin
propagation, so they cannot disagree about what "async" means or which threads
reach a port.

A check declares whether it needs the flow map. Checks that do are skipped with
a note when none is supplied, rather than reporting on guesses.
"""

import logging
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Dict, FrozenSet, List, Optional, Set, Tuple

from . import rules
from .lint_directives import FppDirectiveIndex
from .topology_graph import (
    TASK_PRIORITY_DEFAULT,
    UNKNOWN_THREAD,
    InstanceInfo,
    PortKey,
    Severity,
    SyncKind,
    TopologyGraph,
    origin_instance,
)

logger = logging.getLogger(__name__)

# Port types the checks recognize structurally, rather than by instance name
PING_TYPE = "Svc.Ping"
SCHED_TYPE = "Svc.Sched"
CYCLE_TYPE = "Svc.Cycle"
BUFFER_SEND_TYPE = "Fw.BufferSend"
BUFFER_GET_TYPE = "Fw.BufferGet"
TIME_TYPE = "Fw.Time"
LOG_TYPE = "Fw.Log"
TLM_TYPE = "Fw.Tlm"
# The event packet fabric a FATAL report travels: EventManager receives events on
# Fw.Log, buffers them, and forwards each as an Fw.Com packet toward the downlink.
COM_TYPE = "Fw.Com"
# The FatalAnnounce out-port type (EventManager -> FatalHandler). EventManager
# invokes it only for FATAL severity (EventManager.cpp: if (FATAL == severity)),
# so a chain that reaches it is FATAL-carrying, not an every-event path.
FATAL_EVENT_TYPE = "Svc.FatalEvent"
# Command registration: a component hands its opcodes to the dispatcher through
# a Fw.CmdReg port. This runs once at startup, single-threaded, before tasks
# start, so writes it makes (the dispatch table) are not a runtime race.
CMD_REG_TYPE = "Fw.CmdReg"

FATAL_SEVERITY = "FATAL"

# The component's guarded-port mutex identity, as used in the held-lock model.
# A guarded input-port handler holds it across its whole body (a topology fact -
# the port kind - so the check adds it, not the C++ model); a this->lock() span in
# any handler resolves to the SAME id in the flow map's held_locks, so the two
# coordinate. Within one instance's access map it unambiguously means that
# instance's m_guardedPortMutex.
GUARDED_LOCK = "<guarded>"

# The parameter framework lock (m_paramLock) is taken by the generated base, not
# named in the impl, so it is represented by this token. It is deliberately
# distinct from the guarded-port (component) mutex. F' releases m_paramLock before
# calling parameterUpdated, so the hook holds NO param lock (it is modeled as a
# leaf acquisition only) - a member a guarded/sync port and the hook both touch is
# therefore a real race, which is why this token never enters the hook's held set.
PARAM_LOCK = "<param-lock>"

# The parameter framework hooks, keyed in the flow map as handlers reached from
# the SET_<PARAM> command path (see component_call_graph.PARAM_HOOK_ENTRIES).
PARAM_HOOK_ENTRIES = ("param:updated", "param:loaded")

THREAD_PREFIX = "<thread:"

# Cap on any evidence list that grows with topology size (thread fan-in, mutex
# contenders): show this many, then "(+N more)". A full dump - 100+ names on
# a large deployment - is unreadable, and the count already conveys the scale.
_EVIDENCE_CAP = 12


def _thread_label(origin: str) -> str:
    """A thread origin with its ``<thread:...>`` wrapper stripped for output."""
    if origin.startswith(THREAD_PREFIX):
        return origin[len(THREAD_PREFIX) : -1]
    return origin


# ----------------------------------------------------------------------
# Finding-subject parsing, shared by every report that collapses the same issue
# on many instances of one component type (the data-race triage and the
# fprime-lint aggregate). A subject is "<instance>.<member>"; the instance may be
# dotted (subsysA.filters.ctrl) and a subject with no dot (a lock-order cycle,
# a bare instance) has no instance part.
# ----------------------------------------------------------------------


def subject_instance(subject: str) -> str:
    """The instance path of a subject, or "" when it has no ``.`` separator."""
    return subject.rpartition(".")[0]


def subject_member(subject: str) -> str:
    """The member/port segment: everything after the last ``.``, or the whole
    subject when it has none."""
    return subject.rpartition(".")[2]


def subject_component(graph: "TopologyGraph", subject: str) -> str:
    """The FPP component type behind a subject's instance, so the same issue on
    many instances of one type collapses to one group. Falls back to the instance
    path when the instance is unknown or carries no type - a non-instance subject,
    or a stub graph in tests whose instances are bare objects."""
    instance = subject_instance(subject)
    info = graph.instances.get(instance)
    if info is None:
        return instance
    return getattr(info, "component_name", "") or instance


@dataclass
class Finding:
    """One result from one check"""

    check: str
    severity: Severity
    subject: str
    message: str
    evidence: List[str] = field(default_factory=list)
    #: A machine-readable sub-kind within the check, for triage (e.g. the
    #: data-race check tags each finding "dual-writer" or "torn-read").
    category: Optional[str] = None
    #: The stable FTA-NNNNN rule code (see rules.py). The reader's handle: the
    #: terse label and full flavor live in the registry, keyed by this.
    code: str = ""


class Check(ABC):
    """A single analysis over the graph"""

    id: str = ""
    name: str = ""
    #: Whether the check's answer is only meaningful with real C++ call flow
    requires_flow: bool = False

    @abstractmethod
    def run(self, graph: TopologyGraph) -> List[Finding]:
        """Produce findings for one topology"""

    def finding(
        self,
        severity: Severity,
        subject: str,
        message: str,
        code: str,
        evidence: Optional[List[str]] = None,
        category: Optional[str] = None,
    ) -> Finding:
        """One finding from this check, stamped with its id and rule code"""
        return Finding(
            self.id, severity, subject, message, evidence or [], category, code
        )

    # -- helpers shared by several checks --------------------------------

    @staticmethod
    def thread_priority(graph: TopologyGraph, origin: str) -> Optional[int]:
        """Task priority behind a thread origin label, when it names one.

        Resolves the origin to its owning instance via the shared parser, so a
        spawned Os::Task origin (``<thread:inst:routine>``) maps to ``inst`` and
        gets a priority instead of silently being dropped. An origin whose
        instance declares no explicit priority is ranked at the default baseline
        (below every explicit priority), never ``None`` - a real thread of
        control always has a place in the priority order.
        """
        instance = origin_instance(origin)
        if instance is None:
            return None
        info = graph.instances.get(instance)
        if info is None:
            return None
        return (
            info.task_priority
            if info.task_priority is not None
            else TASK_PRIORITY_DEFAULT
        )

    @staticmethod
    def handlers(info: InstanceInfo) -> List[Tuple[str, str, SyncKind]]:
        """Every (port, flow entry, kind) triple on an instance"""
        return [
            (port, entry, kind)
            for port, kinds in sorted(info.input_ports.items())
            for kind in sorted(kinds, key=str)
            for entry in info.flow_entries(port, kind)
        ]

    @staticmethod
    def ports_of_type(info: InstanceInfo, type_name: str) -> List[str]:
        """Every port of one FPP port type, input or output"""
        return sorted(port for port, ty in info.port_types.items() if ty == type_name)

    @staticmethod
    def outputs_of_type(info: InstanceInfo, type_name: str) -> List[str]:
        return [p for p in Check.ports_of_type(info, type_name) if p in info.output_ports]

    @staticmethod
    def inputs_of_type(info: InstanceInfo, type_name: str) -> List[str]:
        return [p for p in Check.ports_of_type(info, type_name) if p in info.input_ports]

    @staticmethod
    def reached_by_type(
        graph: TopologyGraph, instance: str, info: InstanceInfo, type_name: str
    ) -> Set[str]:
        """Instances wired to this one's output ports of a given port type"""
        return {
            dest.instance
            for port in Check.outputs_of_type(info, type_name)
            for dest in graph.destinations(instance, port)
        }


# ----------------------------------------------------------------------
# 2 - priority inversion window
# ----------------------------------------------------------------------


class PriorityInversionWindow(Check):
    """Spread of task priorities contending for one instance's mutex"""

    id = "priority-inversion-window"
    name = "Priority inversion window"
    # Thread-origin propagation walks the flow map
    requires_flow = True

    def run(self, graph: TopologyGraph) -> List[Finding]:
        findings: List[Finding] = []
        for name, info in sorted(graph.instances.items()):
            guarded = info.guarded_entries()
            if not guarded:
                continue

            origins: Set[str] = set()
            for port in guarded:
                origins |= graph.threads_reaching(PortKey(name, port))

            priorities = {
                origin: self.thread_priority(graph, origin) for origin in origins
            }
            known = {o: p for o, p in priorities.items() if p is not None}
            if len(set(known.values())) < 2:
                continue

            low = min(known.items(), key=lambda kv: kv[1])
            high = max(known.items(), key=lambda kv: kv[1])
            window = high[1] - low[1]

            evidence = [
                f"priority spread: {window} ({low[1]} to {high[1]})",
                f"guarded ports: {', '.join(guarded)}",
            ]
            # Both caller lists grow with topology size (on a large deployment one
            # mutex can be taken by 100+ threads), so cap them - a full dump is unreadable
            # and the spread above already carries the verdict. Same cap style as
            # the data-race analyzer's _thread_list.
            known_sorted = sorted(known.items(), key=lambda kv: (-kv[1], kv[0]))
            evidence += [
                f"  {_thread_label(origin)} priority {priority}"
                for origin, priority in known_sorted[:_EVIDENCE_CAP]
            ]
            if len(known_sorted) > _EVIDENCE_CAP:
                evidence.append(f"  (+{len(known_sorted) - _EVIDENCE_CAP} more)")
            unknown = {o for o, p in priorities.items() if p is None}
            if unknown:
                evidence.append(
                    f"  unattributed callers ({len(unknown)}): {_thread_list(unknown)}"
                )
            # When the linked Os mutex inherits priority (F' Posix sets
            # PTHREAD_PRIO_INHERIT), the low-priority holder is boosted to the
            # waiter's priority, so the inversion is bounded by ONE critical
            # section - not a defect. Detected from the build (flow map), the
            # spread becomes context (INFO), not a WARNING. WARNING is reserved
            # for an Os layer that does not inherit (or an undetermined one).
            if graph.flow.priority_inheritance:
                severity = Severity.INFO
                evidence.append(
                    "note: priority inheritance in effect (Os mutex sets "
                    "PTHREAD_PRIO_INHERIT); wait bounded by one critical section"
                )
            else:
                severity = Severity.WARNING if window >= 10 else Severity.INFO
                evidence.append(
                    "note: bounded if mutex uses priority inheritance "
                    "(Os protocol not detected in this build)"
                )

            findings.append(
                self.finding(
                    severity=severity,
                    subject=name,
                    code=rules.FTA_PRIORITY_WINDOW,
                    message=(
                        f"{name}'s mutex is taken by threads spanning {window} "
                        f"priority levels ({low[1]} to {high[1]})."
                    ),
                    evidence=evidence,
                )
            )
        return findings


# ----------------------------------------------------------------------
# 3 - unconnected output port actually invoked
# ----------------------------------------------------------------------


def _real_threads(graph: TopologyGraph, key: PortKey) -> List[str]:
    """Sorted, labelled real threads reaching a port - the ``<unknown>`` sentinel
    dropped. Empty means "reached by no real thread": nothing in this deployment
    drives it (or only an unattributable path does), which is what distinguishes a
    live handler that can assert from a floating/unused one."""
    threads = graph.threads_reaching(key) - {UNKNOWN_THREAD}
    return sorted(_thread_label(t) for t in threads)


def _unconnected_invocations(graph: TopologyGraph):
    """Yield, per handler that invokes an unconnected, unguarded output port,
    ``(instance, input_port, entry, offending, unconditional, reachable)``.

    ``offending`` is the sorted unconnected ports it calls; ``unconditional`` the
    subset called on every path through the handler; ``reachable`` the real
    threads reaching the handler's own input port (empty => a dead handler). The
    two unconnected-port checks share this so they cannot disagree about what a
    handler invokes or whether it runs.
    """
    for name, info in sorted(graph.instances.items()):
        unconnected = {
            port
            for port in info.output_ports
            if not graph.destinations(name, port)
        }
        if not unconnected:
            continue

        for port, entry, _kind in Check.handlers(info):
            invoked = set(graph.outputs_for(info, entry))
            # Ports called on every path (not inside a branch/loop); a superset
            # check, so unconditional ports missing from ``invoked`` still count.
            unconditional = set(
                graph.flow.facet(info.component_name, entry, "unconditional_ports")
            )
            # A call guarded by isConnected_<port>_OutputPort is correct.
            guarded = set(
                graph.flow.facet(info.component_name, entry, "guarded_ports")
            )
            # A port asserted-connected via FW_ASSERT(isConnected_<port>...) must
            # be connected or the assert FATALs, so an unconnected one is a defect
            # even if the port itself is never invoked - the assert alone reboots.
            asserted = set(
                graph.flow.facet(
                    info.component_name, entry, "asserted_connected_ports"
                )
            )
            offending = sorted(
                ((invoked | unconditional | asserted) & unconnected) - guarded
            )
            if not offending:
                continue
            reachable = _real_threads(graph, PortKey(name, port))
            yield name, port, entry, offending, unconditional, reachable


class UnconnectedPort(Check):
    """A reachable handler invokes an unconnected output port, which asserts"""

    id = "unconnected-port"
    name = "Unconnected port that can assert"
    requires_flow = True

    def run(self, graph: TopologyGraph) -> List[Finding]:
        findings: List[Finding] = []
        for name, port, entry, offending, unconditional, reachable in (
            _unconnected_invocations(graph)
        ):
            # Dead handler: no real thread reaches its own input port, so the call
            # never executes and cannot assert - reported as a disconnected
            # instance instead (never a finding with an empty reachable-from line).
            if not reachable:
                continue
            for out_port in offending:
                if out_port in unconditional:
                    # On every path through the handler -> asserts every run.
                    findings.append(
                        self.finding(
                            severity=Severity.ERROR,
                            subject=f"{name}.{out_port}",
                            code=rules.FTA_UNCONNECTED_REACHABLE,
                            message=(
                                f"Handler {entry} (input {port}) invokes unconnected "
                                f"output port {out_port} on every path, so it asserts "
                                f"every time it runs."
                            ),
                            evidence=[
                                f"invoked unconditionally by: {port} ({entry})",
                                f"reachable from: {', '.join(reachable)}",
                            ],
                            category="unconditional",
                        )
                    )
                else:
                    # Reachable but only inside a branch: a hazard, not a claim.
                    findings.append(
                        self.finding(
                            severity=Severity.WARNING,
                            subject=f"{name}.{out_port}",
                            code=rules.FTA_UNCONNECTED_REACHABLE,
                            message=(
                                f"Nothing is connected to output port {out_port}, but "
                                f"handler {entry} (input {port}) can reach it."
                            ),
                            evidence=[
                                f"invoked by: {port} ({entry})",
                                f"reachable from: {', '.join(reachable)}",
                            ],
                            category="reachable",
                        )
                    )
        return findings


class DisconnectedInstance(Check):
    """A handler that would call an unconnected port is itself never reached"""

    id = "disconnected-instance"
    name = "Disconnected component instance"
    requires_flow = True

    def run(self, graph: TopologyGraph) -> List[Finding]:
        findings: List[Finding] = []
        dead_handler_instances: Set[str] = set()
        for name, port, entry, offending, _unconditional, reachable in (
            _unconnected_invocations(graph)
        ):
            # The counterpart of UnconnectedPort: the same would-assert handler,
            # but its input port is reached by no real thread, so it never runs.
            # Not a crash - a floating/unused instance in this deployment.
            if reachable:
                continue
            dead_handler_instances.add(name)
            ports = ", ".join(offending)
            findings.append(
                self.finding(
                    severity=Severity.INFO,
                    subject=f"{name}.{port}",
                    code=rules.FTA_DISCONNECTED_INSTANCE,
                    message=(
                        f"Input port {port} of {name} is reached by no real thread, "
                        f"so its handler {entry} never runs; it would otherwise call "
                        f"unconnected output port(s) {ports}. A floating/unused "
                        f"instance in this deployment."
                    ),
                    evidence=[
                        f"dead handler: {port} ({entry})",
                        f"would call unconnected: {ports}",
                    ],
                    category="disconnected",
                )
            )
        findings.extend(self._floating_instances(graph, dead_handler_instances))
        return findings

    def _floating_instances(
        self, graph: TopologyGraph, already_reported: Set[str]
    ) -> List[Finding]:
        """Instances that are not a thread of control and that no real thread
        reaches on any input port - genuinely floating in this deployment.

        The dead-handler pass above only fires for an instance that *invokes an
        unconnected output* from a dead handler, so it misses a 0-output-port
        instance (posixTime, staticMemory) and a fully-connected-but-idle one:
        both have no would-assert handler yet sit inert because nothing drives
        them. Flagged once per instance, INFO - dead wiring, not a crash.
        """
        findings: List[Finding] = []
        thread_instances = {
            inst
            for origin in graph.thread_origins()
            if (inst := origin_instance(origin)) is not None
        }
        for name, info in sorted(graph.instances.items()):
            if name in already_reported or name in thread_instances:
                continue
            # A real component with at least one port; skip a bare pseudo-node.
            if not info.input_ports and not info.output_ports:
                continue
            # Reached by a real thread on any input => live, not floating.
            if any(
                _real_threads(graph, PortKey(name, port))
                for port in info.input_ports
            ):
                continue
            findings.append(
                self.finding(
                    severity=Severity.INFO,
                    subject=name,
                    code=rules.FTA_FLOATING_INSTANCE,
                    message=(
                        f"{name} has no thread of its own and no real thread reaches "
                        f"any of its input ports, so nothing in this deployment "
                        f"drives it - a floating/unused instance."
                    ),
                    evidence=[
                        f"kind: {info.kind}",
                        f"input ports: {len(info.input_ports)}",
                        f"output ports: {len(info.output_ports)}",
                    ],
                    category="floating",
                )
            )
        return findings


# ----------------------------------------------------------------------
# 4 - pure sync cycles
# ----------------------------------------------------------------------


class SyncCycle(Check):
    """A cycle of sync ports takes no mutex, so it is unbounded recursion"""

    id = "sync-cycle"
    name = "Pure sync cycle"
    requires_flow = True

    def run(self, graph: TopologyGraph) -> List[Finding]:
        findings: List[Finding] = []
        # Dedup on the canonical rotation of the back-edge cycle segment, NOT the
        # whole path: one loop reached through several acyclic lead-ins (the AOS
        # framer loop, entered from coapClient / SpacePacketFramer / directly) is
        # the SAME loop and must report once, not once per lead-in.
        reported: Set[Tuple[Tuple[str, str], ...]] = set()

        for name, info in sorted(graph.instances.items()):
            for port, entry, kind in self.handlers(info):
                if kind != SyncKind.SYNC:
                    continue
                self._walk(
                    graph, name, entry, [f"{name}.{port}"], [], findings, reported
                )
        return findings

    def _walk(self, graph, instance, entry, path, node_path, findings, reported):
        """Follow sync-only hops, reporting a revisit of the current path.

        ``node_path`` is the ordered list of (instance, flow-entry) nodes on the
        current path, parallel to the display ``path``; keeping it ordered lets
        the revisit be sliced back to just the cyclic segment (the SCC back edge),
        excluding the acyclic lead-in.
        """
        node = (instance, entry)
        if node in node_path:
            start = node_path.index(node)
            cycle = node_path[start:]  # the actual loop, lead-in dropped
            # Canonical rotation: start the cycle at its lexicographically
            # smallest node so the same loop keys identically regardless of which
            # node the walk happened to enter it from.
            pivot = min(range(len(cycle)), key=cycle.__getitem__)
            canonical = tuple(cycle[pivot:] + cycle[:pivot])
            if canonical in reported:
                return
            reported.add(canonical)
            cyclic_path = path[start:]  # display of the loop only
            findings.append(
                self.finding(
                    severity=Severity.WARNING,
                    subject=" -> ".join(cyclic_path),
                    code=rules.FTA_SYNC_CYCLE,
                    message="Handlers call each other through sync ports only.",
                    evidence=cyclic_path,
                )
            )
            return
        if len(path) > 24:
            return

        node_path = [*node_path, node]

        for _source, dest, dest_info, _kind in graph.outward_hops(instance, entry):
            # Sync only: a guarded hop is the deadlock analyzer's business, and
            # an async hop is a thread boundary. The port has to be purely
            # sync, not sync under one alias and guarded under another.
            if dest_info.input_ports.get(dest.port) != {SyncKind.SYNC}:
                continue
            for nxt in dest_info.flow_entries(dest.port, SyncKind.SYNC):
                self._walk(
                    graph,
                    dest.instance,
                    nxt,
                    [*path, f"{dest}"],
                    node_path,
                    findings,
                    reported,
                )


# ----------------------------------------------------------------------
# 5 - ping coverage and vacuous liveness
# ----------------------------------------------------------------------


class PingCoverage(Check):
    """Threads that are unmonitored, or monitored in a way that proves nothing"""

    id = "ping-coverage"
    name = "Liveness monitoring"

    def run(self, graph: TopologyGraph) -> List[Finding]:
        findings: List[Finding] = []
        for name, info in sorted(graph.instances.items()):
            # An active component's thread and a queued component's queue-drain
            # are both liveness contexts a ping proves: the ping is answered off
            # the queue, so a hung thread or a stalled drain times it out. A
            # passive component with its own Os::Task loop (a driver's
            # read/reconnect thread, recovered from the C++ - not in the FPP kind)
            # is likewise a real thread of control that can wedge blocked in
            # recvfrom/::read or spinning in a reconnect retry. A passive
            # component with none of these has no thread, so a ping proves nothing.
            driver_tasks = graph.flow.tasks_for(info.component_name)
            if info.is_own_thread:
                noping_severity = Severity.WARNING
                noping_code = rules.FTA_PING_ACTIVE_UNMONITORED
                noping_msg = "No health ping reaches this active component."
            elif info.is_queued:
                noping_severity = Severity.INFO
                noping_code = rules.FTA_PING_QUEUED_UNMONITORED
                noping_msg = "No health ping reaches this queued component."
            elif driver_tasks:
                noping_severity = Severity.WARNING
                noping_code = rules.FTA_PING_TASK_UNMONITORED
                names = ", ".join(sorted(t.get("name", "?") for t in driver_tasks))
                noping_msg = (
                    f"No health ping reaches this component's own Os::Task "
                    f"thread(s) ({names})."
                )
            else:
                continue

            ping_inputs = self.inputs_of_type(info, PING_TYPE)
            connected = [
                port for port in ping_inputs if str(PortKey(name, port)) in graph.connected_inputs()
            ]

            if not connected:
                findings.append(
                    self.finding(
                        severity=noping_severity,
                        subject=name,
                        code=noping_code,
                        message=noping_msg,
                        evidence=[f"kind: {info.kind}"],
                    )
                )
                continue

            for port in connected:
                kinds = info.input_ports.get(port, set())
                if SyncKind.ASYNC in kinds:
                    continue
                kind_label = "/".join(str(k) for k in sorted(kinds, key=str))
                findings.append(
                    self.finding(
                        severity=Severity.ERROR,
                        subject=f"{name}.{port}",
                        code=rules.FTA_PING_VACUOUS,
                        message=(
                            f"Ping port is {kind_label}, not async: answered on the "
                            f"pinger's thread."
                        ),
                        evidence=[f"ping kind: {kind_label}", f"instance kind: {info.kind}"],
                    )
                )
        return findings


# ----------------------------------------------------------------------
# 6 - member data race
# ----------------------------------------------------------------------


@dataclass(frozen=True)
class MemberAccess:
    """One handler's touch of one component member"""

    handler: str
    kind: SyncKind
    threads: FrozenSet[str]
    writes: bool
    #: Locks the handler holds across the access, beyond the component mutex
    locks: Tuple[str, ...] = ()
    #: The input port whose handler this is, so its call chain can be traced
    #: back to each reaching thread's origin (like the deadlock analysis does).
    port: str = ""


def _thread_list(threads: Set[str], cap: int = _EVIDENCE_CAP) -> str:
    """Thread names for evidence: the ``<thread:...>`` wrapper stripped (they are
    all threads), sorted, and capped - a broadly fanned-in member (e.g. a command
    dispatcher's table, reached by every registrant) is unreadable if all 300+ are
    listed, and the count already conveys the fan-in."""

    def label(thread: str) -> str:
        return thread[len("<thread:") : -1] if thread.startswith("<thread:") else thread

    names = sorted(label(t) for t in threads)
    if len(names) <= cap:
        return ", ".join(names)
    return ", ".join(names[:cap]) + f", (+{len(names) - cap} more)"


def _accessor_threads(threads: Set[str], instance: str) -> str:
    """Threads reaching a member of ``instance``, with that instance's own thread
    shown as ``self`` rather than repeating the instance name - it is the subject,
    so naming it on every line is noise."""
    own = f"<thread:{instance}>"
    foreign = {t for t in threads if t != own}
    label = _thread_list(foreign) if foreign else ""
    if own in threads:
        label = f"{label}, self" if label else "self"
    return label


class DataRace(Check):
    """Members reached by more than one thread, with at least one writer"""

    id = "data-race"
    name = "Member data race"
    requires_flow = True

    def run(self, graph: TopologyGraph) -> List[Finding]:
        findings: List[Finding] = []
        for name, info in sorted(graph.instances.items()):
            for member, accesses in sorted(self._access_map(graph, name, info).items()):
                finding = self.classify(name, member, accesses)
                if finding:
                    findings.append(finding)
        return findings

    def _access_map(
        self, graph: TopologyGraph, name: str, info: InstanceInfo
    ) -> Dict[str, List[MemberAccess]]:
        """Which threads reach each member of one instance, and how.

        An async handler runs on the instance's own thread and is serialized
        with its other async handlers by the queue, so it is recorded as that
        one thread. A sync or guarded handler runs on whichever thread called
        it, which is what makes the same member reachable from several. A
        trampoline port (one that hands its work to an own internal queued port)
        also runs on the own thread: its sync-mode direct execution is the
        mode-exclusive alternative to the queued path, never a second thread.
        """
        access: Dict[str, List[MemberAccess]] = {}
        trampolines = graph.trampoline_entries(name)
        # Locks the queue-pump path holds: an async handler of a queued component
        # runs under them (an async handler pumped from a guarded tick holds the
        # guarded mutex; one pumped from a sync schedIn holds nothing).
        pump_held = self._pump_held_locks(graph, info)
        for port, entry, kind in self.handlers(info):
            if info.port_types.get(port) == CMD_REG_TYPE:
                # Command registration runs once at startup, single-threaded, so
                # the dispatch table it builds is not accessed concurrently.
                continue
            reads = graph.flow.facet(info.component_name, entry, "fields_read")
            writes = graph.flow.facet(info.component_name, entry, "fields_written")
            held = set(graph.flow.held_locks(info.component_name, entry))
            if not reads and not writes:
                continue

            if kind == SyncKind.ASYNC or port in trampolines:
                if info.is_queued:
                    # A queued component has no thread of its own; its async
                    # handlers run - serialized by the queue - on whatever
                    # thread(s) pump it. Attribute them there, not to a phantom
                    # own thread, so its members do not appear self-raced.
                    threads = frozenset(graph.pump_threads(name))
                    held |= pump_held
                else:
                    threads = frozenset({f"<thread:{name}>"})
                if not threads:
                    continue
            else:
                raw = graph.threads_reaching(PortKey(name, port))
                if not raw:
                    # No thread at all substantiates this handler - the port is
                    # unconnected/dead. Drop it: nothing drives it here.
                    continue
                # Keep the <unknown> sentinel when it is the ONLY reacher: a real
                # but unattributed thread does drive the port (threads_reaching
                # returns <unknown> only for a *connected* port). The proven-race
                # gate still excludes <unknown> (see _race_threads), so this does
                # not manufacture a WARNING; it lets _latent_race surface the
                # hazard at INFO instead of silently dropping it.
                threads = frozenset(raw)

            # For a plain input port the entry repeats the port name; only a
            # command port (entry "cmd:<MNEMONIC>") differs, and there both parts
            # carry information.
            handler_label = port if entry == port else f"{port}:{entry}"
            locks = tuple(sorted(held))
            for member, writing in [(m, False) for m in reads] + [
                (m, True) for m in writes
            ]:
                access.setdefault(member, []).append(
                    MemberAccess(
                        handler=handler_label,
                        kind=kind,
                        threads=threads,
                        writes=writing,
                        locks=locks,
                        port=port,
                    )
                )
        self._add_param_hook_accesses(graph, name, info, access)
        return access

    @staticmethod
    def _pump_held_locks(
        graph: TopologyGraph, info: InstanceInfo
    ) -> FrozenSet[str]:
        """Locks held at the point a queued instance's queue is pumped.

        An async handler runs, serialized by the queue, on whatever thread pumps
        it - and with whatever locks that pump call holds. A guarded pump handler
        (its input port takes the guarded mutex, held across its whole body incl.
        the dispatchCurrentMessages call) contributes the guarded mutex; a sync
        pump handler holds nothing. Intersected across pumps, so a lock counts
        only if held on every pump path (the safe direction)."""
        if not getattr(info, "is_queued", False):
            return frozenset()
        held_per_pump: List[Set[str]] = []
        for port, kinds in info.input_ports.items():
            entries = {
                entry for kind in kinds for entry in info.flow_entries(port, kind)
            }
            if not any(
                graph.flow.handler_pumps_queue(info.component_name, entry)
                for entry in entries
            ):
                continue
            held: Set[str] = set()
            if SyncKind.GUARDED in kinds:
                held.add(GUARDED_LOCK)
            held_per_pump.append(held)
        if not held_per_pump:
            return frozenset()
        return frozenset(set.intersection(*held_per_pump))

    def _add_param_hook_accesses(
        self,
        graph: TopologyGraph,
        name: str,
        info: InstanceInfo,
        access: Dict[str, List[MemberAccess]],
    ) -> None:
        """Attribute a parameter hook's member touches to the param-set thread.

        parameterUpdated (and parametersLoaded) are framework hooks, not typed
        input ports, so handlers() never enumerates them - yet parameterUpdated is
        reached from the auto-generated SET_<PARAM> command path. Its member
        accesses therefore run on the thread(s) that dispatch that command: the
        command dispatcher's thread for a passive/guarded target, the component's
        own queue thread when the set command is async (both are exactly what
        threads_reaching(cmd_port) yields). The hook runs under m_paramLock, *not*
        the guarded-port mutex, so a member a guarded/sync port and the hook both
        touch is not mutually excluded - a race the port model alone misses.
        """
        if info.cmd_port is None:
            return  # no command interface: the hook is only reachable at load
        reads: Set[str] = set()
        writes: Set[str] = set()
        held: Set[str] = set()
        found = False
        for entry in PARAM_HOOK_ENTRIES:
            entry_reads = graph.flow.facet(info.component_name, entry, "fields_read")
            entry_writes = graph.flow.facet(info.component_name, entry, "fields_written")
            if entry_reads or entry_writes:
                found = True
            reads.update(entry_reads)
            writes.update(entry_writes)
            # The hook holds NO param lock (F' releases m_paramLock before calling
            # parameterUpdated), only any explicit lock the hook body itself takes.
            held.update(graph.flow.held_locks(info.component_name, entry))
        if not found:
            return
        threads = frozenset(
            graph.threads_reaching(PortKey(name, info.cmd_port)) - {UNKNOWN_THREAD}
        )
        if not threads:
            return  # command port drives nothing here: no real thread issues it
        locks = tuple(sorted(held))
        for member, writing in [(m, False) for m in reads - writes] + [
            (m, True) for m in writes
        ]:
            access.setdefault(member, []).append(
                MemberAccess(
                    handler="parameterUpdated",
                    kind=SyncKind.SYNC,
                    threads=threads,
                    writes=writing,
                    locks=locks,
                    port=info.cmd_port,
                )
            )

    @staticmethod
    def _held_locks(access: MemberAccess) -> Set[str]:
        """The lock identities actually held whenever this access runs.

        The explicit spans the C++ shows (its ``locks`` - this->lock() -> the
        guarded mutex, an Os::ScopeLock / atomic span, or a queue-pump lock)
        plus, for a guarded input-port handler, the guarded-port mutex it holds
        across its whole body (a topology fact, not visible in the C++)."""
        held = set(access.locks)
        if access.kind == SyncKind.GUARDED:
            held.add(GUARDED_LOCK)
        return held

    @classmethod
    def _is_synchronized(cls, accesses: List[MemberAccess]) -> bool:
        """Whether locking serializes every concurrent access to this member.

        Pairwise, against the one held-lock model: two accesses are synchronized
        iff a common lock identity is held at BOTH points. A member is safe when
        no two accesses that can run on different threads - at least one a write -
        hold disjoint lock sets. This is exactly the race definition, so a
        same-thread writer paired with an unlocked same-thread reader (a lock-free
        getter reading vs a guarded swap) is not a hazard, while a guarded write
        and an unguarded read on two threads still is.
        """
        # An async-only member is serialized by the instance's own queue.
        if all(e.kind == SyncKind.ASYNC for e in accesses):
            return True
        held = [cls._held_locks(a) for a in accesses]
        reals = [{t for t in a.threads if t != UNKNOWN_THREAD} for a in accesses]
        for i, a in enumerate(accesses):
            # Self-pair: one handler reached by two threads runs concurrently with
            # itself, so a write it makes with no held lock is a race on its own.
            if a.writes and len(reals[i]) >= 2 and not held[i]:
                return False
            for j in range(i + 1, len(accesses)):
                b = accesses[j]
                if not (a.writes or b.writes):
                    continue  # two reads never race
                # Can the two run on different threads at all?
                if not any(ta != tb for ta in reals[i] for tb in reals[j]):
                    continue
                if not (held[i] & held[j]):
                    return False  # a concurrent writing pair with no common lock
        return True

    @staticmethod
    def _race_threads(accesses: List[MemberAccess]) -> Set[str]:
        """The distinct real threads that reach a member (dropping <unknown>)."""
        if not accesses:
            return set()
        return set().union(*(e.threads for e in accesses)) - {UNKNOWN_THREAD}

    def _is_race(self, accesses: List[MemberAccess]) -> bool:
        """Whether a member's access pattern is a race worth reporting.

        Two or more distinct real threads reach it, at least one writes, and
        nothing already serializes them. <unknown> never counts as a thread: a
        race needs two distinct named threads, not one paired with an
        unattributed caller (which only ever manufactured phantom findings). We
        deliberately do not classify the shape beyond this - the point is to show
        who touches the member and how each thread gets there.
        """
        threads = self._race_threads(accesses)
        if len(threads) < 2:
            return False
        if not any(e.writes for e in accesses):
            return False
        return not self._is_synchronized(accesses)

    def _latent_race(self, accesses: List[MemberAccess]) -> bool:
        """A member that is not a *proven* race but could be one once a currently
        unattributed caller is resolved.

        The recall gap: a genuine second thread on a guarded/sync accessor (a
        guarded getter) sometimes resolves only to ``<unknown>``. The proven-race
        gate drops it - a live race needs two distinct *real* threads - which
        silently loses the hazard. This flags exactly that shape: at least one
        real thread reaches the member, at least one accessor is reached *only* by
        ``<unknown>``, some accessor writes, and a real accessor and the unknown
        accessor hold no common lock (so if the unknown side is a distinct thread
        they race). It is deliberately reported at INFO, never promoted, so the
        old ``<unknown>``-as-a-thread false-positive flood does not return.
        """
        if self._is_race(accesses):
            return False  # already proven (>=2 real threads): a WARNING, not this
        real_accesses = [a for a in accesses if set(a.threads) - {UNKNOWN_THREAD}]
        unknown_accesses = [
            a for a in accesses if set(a.threads) == {UNKNOWN_THREAD}
        ]
        if not real_accesses or not unknown_accesses:
            return False
        if not any(a.writes for a in accesses):
            return False
        for real in real_accesses:
            for unknown in unknown_accesses:
                if not (real.writes or unknown.writes):
                    continue  # two reads never race
                if not (self._held_locks(real) & self._held_locks(unknown)):
                    return True
        return False

    def classify(
        self, name: str, member: str, accesses: List[MemberAccess]
    ) -> Optional[Finding]:
        """A finding for one member's access pattern, or None if it is not a race.

        The finding just says who accesses the member and how each thread reaches
        it - no dual-writer/torn-read split; both are unsynchronized shared state
        and the fix is the same. The dedicated analyzer adds the full per-thread
        call chain (like the deadlock analysis) when asked."""
        if not self._is_race(accesses):
            # Not proven, but a real thread plus an unattributed guarded/sync
            # accessor is a latent race - surface at INFO so it is not dropped.
            if self._latent_race(accesses):
                return self._latent_finding(name, member, accesses)
            return None
        threads = self._race_threads(accesses)
        short = member.rsplit("::", 1)[-1]

        def group(label: str, entries: List[MemberAccess]) -> List[str]:
            if not entries:
                return []
            return [f"{label}:"] + [
                f"  {e.handler} [{e.kind}] - {_accessor_threads(e.threads, name)}"
                for e in sorted(entries, key=lambda e: e.handler)
            ]

        writers = [e for e in accesses if e.writes]
        readers = [e for e in accesses if not e.writes]
        return self.finding(
            severity=Severity.WARNING,
            subject=f"{name}.{short}",
            code=rules.FTA_DATA_RACE,
            message=f"{short} is reached by {len(threads)} threads.",
            evidence=[
                f"threads ({len(threads)}): {_accessor_threads(threads, name)}",
                *group("writers", writers),
                *group("readers", readers),
            ],
        )

    def _latent_finding(
        self, name: str, member: str, accesses: List[MemberAccess]
    ) -> Finding:
        """An INFO finding for a latent (thread-unresolved) race - see
        _latent_race. Names the resolved thread(s) and the unattributed accessor
        so a reader can decide whether that caller is a real second thread."""
        short = member.rsplit("::", 1)[-1]
        real = self._race_threads(accesses)
        unresolved = sorted(
            {a.handler for a in accesses if set(a.threads) == {UNKNOWN_THREAD}}
        )
        return self.finding(
            severity=Severity.INFO,
            subject=f"{name}.{short}",
            code=rules.FTA_DATA_RACE_LATENT,
            message=(
                f"{short} is written/read by {_accessor_threads(real, name) or 'a thread'} "
                f"and by an accessor no thread origin accounts for; a latent race "
                f"if that unattributed caller is a distinct thread."
            ),
            evidence=[
                f"resolved thread(s): {_accessor_threads(real, name) or '(none)'}",
                f"unattributed accessor(s): {', '.join(unresolved)}",
            ],
            category="latent",
        )

    def races(
        self, graph: TopologyGraph
    ) -> Dict[str, Tuple[str, List[MemberAccess]]]:
        """subject ("instance.member") -> (instance, accessors) for every raced
        member. Lets the analyzer trace each accessor's call chain without
        re-deriving the access map or parsing evidence strings."""
        out: Dict[str, Tuple[str, List[MemberAccess]]] = {}
        for name, info in sorted(graph.instances.items()):
            for member, accesses in sorted(self._access_map(graph, name, info).items()):
                if self._is_race(accesses):
                    short = member.rsplit("::", 1)[-1]
                    out[f"{name}.{short}"] = (name, accesses)
        return out


# ----------------------------------------------------------------------
# 6b - single-thread sync port contract
# ----------------------------------------------------------------------


class SingleThreadPort(Check):
    """A sync input port a maintainer marked ``# fprime-lint single-thread`` must
    be entered by at most one thread of control.

    The mark is a plain ``#`` comment in the ``.fpp`` (the fpp compiler ignores
    it, so it is read from the raw source, not the compiled model). It can sit on
    a component's own port or on an interface port, in which case it applies to
    every component that imports the interface - the real target, e.g. marking
    ``Svc.Framer.dataIn`` to flag a framer whose sync port is fanned in from two
    threads. More than one distinct real thread reaching such a port is an ERROR;
    one or none is silent.
    """

    id = "single-thread-port"
    name = "Single-thread sync port"
    # threads_reaching walks the flow map (like the data-race check), so it is
    # only meaningful with C++ call flow (or --permissive).
    requires_flow = True

    def run(self, graph: TopologyGraph) -> List[Finding]:
        model = getattr(graph, "model", None)
        if model is None:
            return []
        index = FppDirectiveIndex.from_files(
            loc.file for loc in model.location_map.values()
        )
        if index.is_empty:
            return []

        findings: List[Finding] = []
        for name, info in sorted(graph.instances.items()):
            for port, kinds in sorted(info.input_ports.items()):
                # The contract is specifically about a sync input port; a port
                # dispatched any other way already serializes on a queue/mutex.
                if kinds != {SyncKind.SYNC}:
                    continue
                if not index.is_single_thread(info.component_name, port):
                    continue
                threads = sorted(
                    _thread_label(t)
                    for t in graph.threads_reaching(PortKey(name, port))
                    if t.startswith(THREAD_PREFIX)
                )
                if len(threads) <= 1:
                    continue
                findings.append(
                    self.finding(
                        severity=Severity.ERROR,
                        subject=f"{name}.{port}",
                        code=rules.FTA_SINGLE_THREAD_PORT,
                        message=(
                            f"{port} is marked single-thread but is reached by "
                            f"{len(threads)} threads."
                        ),
                        evidence=[f"threads ({len(threads)}): {', '.join(threads)}"],
                    )
                )
        return findings


# ----------------------------------------------------------------------
# 7 - buffer ownership
# ----------------------------------------------------------------------


class BufferOwnership(Check):
    """A buffer must go back to the manager it came from"""

    id = "buffer-ownership"
    name = "Buffer ownership"

    def run(self, graph: TopologyGraph) -> List[Finding]:
        findings: List[Finding] = []

        for name, info in sorted(graph.instances.items()):
            # Where does this instance allocate from?
            allocators = self.reached_by_type(graph, name, info, BUFFER_GET_TYPE)
            if not allocators:
                continue

            # Where does it hand buffers back to? Only a manager counts as a
            # return; a peer that takes the buffer on is a handoff.
            returns = {
                dest
                for dest in self.reached_by_type(graph, name, info, BUFFER_SEND_TYPE)
                # Only a real manager - one that serves BufferGet (a bufferGetCallee
                # *input*) - frees buffers and asserts on ownership. A deframer/mux
                # that merely allocates its own (a BufferGet *output*) and forwards
                # the buffer is a handoff, not a return to an owner.
                if self.inputs_of_type(graph.instances[dest], BUFFER_GET_TYPE)
            }

            crossed = returns - allocators
            if crossed:
                findings.append(
                    self.finding(
                        severity=Severity.ERROR,
                        subject=name,
                        code=rules.FTA_BUFFER_CROSSED,
                        message=(
                            f"{name} allocates from {', '.join(sorted(allocators))} "
                            f"but returns buffers to {', '.join(sorted(crossed))}."
                        ),
                        evidence=[
                            f"allocates from: {', '.join(sorted(allocators))}",
                            f"returns to: {', '.join(sorted(returns))}",
                            f"crossed owner: {', '.join(sorted(crossed))}",
                        ],
                    )
                )

        # A component that receives buffers and can never pass one on
        for name, info in sorted(graph.instances.items()):
            receives = [
                port
                for port in self.inputs_of_type(info, BUFFER_SEND_TYPE)
                if str(PortKey(name, port)) in graph.connected_inputs()
            ]
            # A buffer manager is the terminal sink - it frees buffers rather than
            # forwarding them - so "no BufferSend output" is correct, not a leak.
            is_manager = bool(self.inputs_of_type(info, BUFFER_GET_TYPE))
            if receives and not is_manager and not self.outputs_of_type(info, BUFFER_SEND_TYPE):
                findings.append(
                    self.finding(
                        severity=Severity.WARNING,
                        subject=name,
                        code=rules.FTA_BUFFER_CANNOT_LEAVE,
                        message=(
                            f"{name} receives buffers on {', '.join(receives)} but "
                            f"declares no {BUFFER_SEND_TYPE} output."
                        ),
                        evidence=[
                            f"inbound: {', '.join(receives)}",
                            f"no {BUFFER_SEND_TYPE} output declared",
                        ],
                    )
                )
        return findings


# ----------------------------------------------------------------------
# 8 - synchronous stack depth
# ----------------------------------------------------------------------


class StackDepth(Check):
    """Deepest synchronous chain per thread, against the declared stack"""

    id = "stack-depth"
    name = "Synchronous stack depth"
    requires_flow = True

    #: Report a chain at least this deep; shallower ones are noise
    MIN_DEPTH = 4

    def run(self, graph: TopologyGraph) -> List[Finding]:
        # Root the deepest-chain search at EVERY thread of control, not only an
        # active component's async entries: a spawned Os::Task's output chain
        # (a UART driver's read loop, ~16 deep), a spontaneous cycle source, and a queued
        # component's pump-driven handler all run a synchronous chain to
        # completion on some thread's stack, and each was previously invisible.
        deepest: Dict[str, List[str]] = {}

        def consider(subject: str, start: PortKey, kind: SyncKind) -> None:
            start_info = graph.instances.get(start.instance)
            if start_info is None:
                return
            for entry in start_info.flow_entries(start.port, kind):
                chain = self._deepest(
                    graph, start.instance, entry, [str(start)], set()
                )
                if len(chain) > len(deepest.get(subject, [])):
                    deepest[subject] = chain

        for origin in graph.thread_origins():
            instance = origin_instance(origin)
            if instance is None:
                continue
            for start, kind in graph.origin_seeds(origin):
                consider(instance, start, kind)

        # A queued component has no own-thread origin, so its async handlers -
        # run inline on whatever thread pumps its queue - are not covered above.
        # Root at each such handler; the chain lives on the pump thread's stack.
        for name, info in graph.instances.items():
            if not info.is_queued:
                continue
            for port, kinds in info.input_ports.items():
                if SyncKind.ASYNC in kinds:
                    consider(name, PortKey(name, port), SyncKind.ASYNC)

        findings: List[Finding] = []
        for subject, chain in sorted(deepest.items()):
            if len(chain) < self.MIN_DEPTH:
                continue
            info = graph.instances.get(subject)
            stack = (
                f"{info.stack_size} bytes"
                if info and info.stack_size
                else "size undeclared"
            )
            findings.append(
                self.finding(
                    severity=Severity.INFO,
                    subject=subject,
                    code=rules.FTA_STACK_DEPTH,
                    message=(
                        f"Deepest synchronous chain on this thread is "
                        f"{len(chain)} components."
                    ),
                    evidence=[
                        f"depth: {len(chain)} components",
                        f"stack: {stack}",
                        *chain,
                    ],
                )
            )
        return findings

    def _deepest(self, graph, instance, entry, path, seen, fatal=False):
        node = (instance, entry)
        if node in seen or len(path) > 24:
            return path
        seen = seen | {node}

        info = graph.instances.get(instance)
        # A chain becomes FATAL-carrying once it passes a handler that can emit a
        # FATAL event: EventManager receives that event on its SYNC LogRecv and
        # only then (if FATAL == severity) invokes FatalAnnounce. Without this the
        # sync LogRecv splices fatalHandler.FatalReceive onto EVERY event-emitting
        # chain, a uniform +1/+2 inflation on ~all findings.
        if info is not None and FATAL_SEVERITY in graph.flow.facet(
            info.component_name, entry, "event_severities"
        ):
            fatal = True

        best = path
        for source, dest, dest_info, kind in graph.outward_hops(instance, entry):
            if kind == SyncKind.ASYNC:
                continue  # a new thread, and a new stack
            # The FatalAnnounce out-port (Svc.FatalEvent) fires only for a FATAL
            # event, so do not extend a non-FATAL chain through it.
            if (
                not fatal
                and info is not None
                and info.port_types.get(source.port) == FATAL_EVENT_TYPE
            ):
                continue
            for nxt in dest_info.flow_entries(dest.port, kind):
                candidate = self._deepest(
                    graph, dest.instance, nxt, [*path, f"{dest}"], seen, fatal
                )
                if len(candidate) > len(best):
                    best = candidate
        return best


# ----------------------------------------------------------------------
# 9 - rate group members
# ----------------------------------------------------------------------


class RateGroupMutexSharing(Check):
    """A rate-group member's mutex is also taken by another thread.

    Only the mutex-contention case is reported: a member scheduled through a
    guarded port (so the cycle takes that member's mutex) whose mutex some other
    real thread also takes, which can hold it when the cycle runs and stall the
    rate group. There is no generic per-rate-group finding - the check is silent
    when nothing shares a member's mutex.
    """

    id = "rate-group-mutexes"
    name = "Rate group mutex sharing"
    requires_flow = True

    def run(self, graph: TopologyGraph) -> List[Finding]:
        # Rate-group threads: an instance that drives a Svc.Sched output off a
        # Svc.Cycle input. Its cycle takes the mutex of every guarded instance its
        # thread reaches - directly scheduled OR transitively through sync/guarded
        # hops (threads_reaching already floods that, the same _propagate_origin
        # the sharer side uses). This is symmetric with the (already transitive)
        # sharer side; the old direct-only walk saw only the immediate Svc.Sched
        # destination and missed a guarded handler reached two hops down (a file
        # I/O helper under a mutex - e.g. a config-file load or a reset).
        rate_group_threads = {
            f"{THREAD_PREFIX}{name}>"
            for name, info in graph.instances.items()
            if self.outputs_of_type(info, SCHED_TYPE)
            and self.inputs_of_type(info, CYCLE_TYPE)
        }
        if not rate_group_threads:
            return []

        findings: List[Finding] = []
        # One finding per guarded MEMBER instance (its mutex is per component), not
        # one per (rate group, member) - a member several rate groups reach would
        # otherwise be reported once per rate group.
        for member_name, member in sorted(graph.instances.items()):
            if f"{THREAD_PREFIX}{member_name}>" in rate_group_threads:
                continue  # a rate group is not its own scheduled member
            gports = member.guarded_entries()
            if not gports:
                continue
            reaching_rgs: Set[str] = set()
            reached_ports: Set[str] = set()
            for gport in gports:
                rgs = rate_group_threads & graph.threads_reaching(
                    PortKey(member_name, gport)
                )
                if rgs:
                    reaching_rgs |= rgs
                    reached_ports.add(gport)
            if not reaching_rgs:
                continue
            # Every other real thread that takes this member's mutex - the sharers
            # the rate-group cycle can stall behind. Exclude the reaching rate
            # groups themselves (they ARE the cycle).
            sharers = self._other_mutex_threads(graph, member_name, reaching_rgs)
            if not sharers:
                continue
            groups = ", ".join(sorted(_thread_label(t) for t in reaching_rgs))
            # The hazard is that another thread holds the member's mutex when the
            # cycle needs it, stalling the rate group. Priority inheritance bounds
            # that stall to ONE critical section (the holder is boosted and cannot
            # be preempted indefinitely by a mid-priority thread), so under PI the
            # finding is only a WARNING when the critical section itself is long -
            # blocking file I/O (a blocking third-party library call) blows the
            # rate-group budget even bounded. Trivial getters / param-sets under PI
            # are INFO. Without PI (or undetected) the unbounded stall keeps every
            # case a WARNING.
            blocking = self._blocking_cost(graph, member, reached_ports)
            if graph.flow.priority_inheritance and not blocking:
                severity = Severity.INFO
                cost_note = (
                    "critical section is trivial; priority inheritance "
                    "bounds the stall to one critical section"
                )
            elif graph.flow.priority_inheritance:
                severity = Severity.WARNING
                cost_note = (
                    f"critical section does blocking I/O ({blocking}); "
                    f"bounds the rate group even under priority inheritance"
                )
            else:
                severity = Severity.WARNING
                cost_note = (
                    "stall is unbounded (Os priority-inheritance not "
                    "detected in this build)"
                )
            findings.append(
                self.finding(
                    severity=severity,
                    subject=str(PortKey(member_name, min(reached_ports))),
                    code=rules.FTA_RATE_GROUP_MUTEX,
                    message=(
                        f"{member_name}'s mutex, taken by the {groups} "
                        f"cycle, is also taken by {', '.join(sharers)}."
                    ),
                    evidence=[
                        f"mutex: {member_name}",
                        f"rate group(s): {groups}",
                        f"guarded ports reached: {', '.join(sorted(reached_ports))}",
                        f"also taken by: {', '.join(sharers)}",
                        f"note: {cost_note}",
                    ],
                )
            )
        return findings

    @staticmethod
    def _blocking_cost(
        graph: TopologyGraph, member: InstanceInfo, ports: Set[str]
    ) -> str:
        """A comma list of blocking/expensive calls the reached guarded handlers
        make in their critical sections (file I/O, blocking third-party calls), or "" when
        trivial. Unioned across every guarded port the rate-group thread enters.
        The extractor records these per handler; an absent facet (older flow map)
        yields "", so the check degrades to trivial."""
        found: Set[str] = set()
        for port in sorted(ports):
            for entry in member.flow_entries(port, SyncKind.GUARDED):
                found.update(
                    graph.flow.facet(member.component_name, entry, "blocking_calls")
                )
        return ", ".join(sorted(found))

    @staticmethod
    def _other_mutex_threads(
        graph: TopologyGraph, instance: str, exclude: Set[str]
    ) -> List[str]:
        """Real threads - other than the reaching rate groups in ``exclude`` -
        that take ``instance``'s mutex (reach any of its guarded entries), the
        same relation the thread-reach analysis calls a mutex's contenders."""
        member = graph.instances[instance]
        threads: Set[str] = set()
        for gport in member.guarded_entries():
            threads |= graph.threads_reaching(PortKey(instance, gport))
        return sorted(
            _thread_label(t)
            for t in threads
            if t.startswith(THREAD_PREFIX) and t not in exclude
        )


# ----------------------------------------------------------------------
# 10 - FATAL path
# ----------------------------------------------------------------------


class FatalPath(Check):
    """Whether a FATAL report can be dropped or queued before it is seen"""

    id = "fatal-path"
    name = "FATAL reporting path"
    requires_flow = True

    def run(self, graph: TopologyGraph) -> List[Finding]:
        findings: List[Finding] = []
        for name, info in sorted(graph.instances.items()):
            emitters = [
                (port, entry)
                for port, entry, _kind in self.handlers(info)
                if FATAL_SEVERITY
                in graph.flow.facet(info.component_name, entry, "event_severities")
            ]
            if not emitters:
                continue

            hazards: List[str] = []
            for log_port in self.ports_of_type(info, LOG_TYPE):
                if log_port not in info.output_ports:
                    continue
                for dest in graph.destinations(name, log_port):
                    dest_info = graph.instances.get(dest.instance)
                    if dest_info is None:
                        continue
                    behavior = dest_info.port_queue_full.get(dest.port, "assert")
                    kinds = dest_info.input_ports.get(dest.port, set())
                    if SyncKind.ASYNC in kinds:
                        hazards.append(f"{dest}: async ({behavior}) - queued")
                    if behavior == "drop":
                        hazards.append(f"{dest}: may drop under load")
                    # The immediate Log dest is typically the (sync) EventManager,
                    # which buffers each event and forwards it as an Fw.Com packet
                    # toward the downlink. The report can be dropped SEVERAL hops
                    # further along that fabric, which the immediate-dest check
                    # above cannot see. Trace the event->com path from this sink
                    # and flag the first async drop on it. Gated on FATAL
                    # provenance: only the path leaving a FATAL emitter's sink,
                    # not the whole com fabric.
                    hazards.extend(self._com_path_hazards(graph, dest.instance))

            if not hazards:
                continue
            findings.append(
                self.finding(
                    severity=Severity.WARNING,
                    subject=name,
                    code=rules.FTA_FATAL_PATH,
                    message=(
                        f"{name} emits a FATAL event, but its reporting path can "
                        f"queue or drop it before it leaves the vehicle."
                    ),
                    evidence=[
                        f"emitters: {', '.join(e for _p, e in emitters)}",
                        *sorted(set(hazards)),
                    ],
                )
            )
        return findings

    def _com_path_hazards(self, graph: TopologyGraph, sink: str) -> List[str]:
        """Hazards on the Fw.Com fabric a buffered event travels from ``sink``.

        EventManager forwards each event it receives as an Fw.Com packet toward
        the downlink, so the FATAL report continues past the (sync) Log dest along
        that fabric. Follow every Fw.Com output transitively - across async hops,
        since a queued-then-dropped report is still dropped - and flag the first
        async input on the path whose queue-full behavior is ``drop`` (where the
        report is silently discarded under load). Reused BFS over destinations(),
        instance-deduped so a com fabric that loops back terminates.
        """
        hazards: List[str] = []
        seen: Set[str] = {sink}
        stack: List[str] = [sink]
        while stack:
            inst = stack.pop()
            src_info = graph.instances.get(inst)
            if src_info is None:
                continue
            for out_port in self.outputs_of_type(src_info, COM_TYPE):
                for dest in graph.destinations(inst, out_port):
                    dest_info = graph.instances.get(dest.instance)
                    if dest_info is None:
                        continue
                    if (
                        SyncKind.ASYNC in dest_info.input_ports.get(dest.port, set())
                        and dest_info.port_queue_full.get(dest.port, "assert") == "drop"
                    ):
                        hazards.append(
                            f"{dest}: async drop on the event->com path "
                            f"(report discarded under load)"
                        )
                    if dest.instance not in seen:
                        seen.add(dest.instance)
                        stack.append(dest.instance)
        return hazards


# ----------------------------------------------------------------------
# 11 - provable queue overflow
# ----------------------------------------------------------------------


class QueueFanout(Check):
    """One stimulus enqueuing more messages than a queue can hold.

    Measures a fan-out amplification ratio, which is a proof of overflow only for
    a self-enqueue (nothing drains the queue while the handler runs); a fan-out
    onto another instance's queue is a ratio to weigh, since that instance drains
    concurrently on its own thread. Hence "fan-out", not "overflow".
    """

    id = "queue-fanout"
    name = "Queue fan-out"
    requires_flow = True

    def run(self, graph: TopologyGraph) -> List[Finding]:
        findings: List[Finding] = []
        for name, info in sorted(graph.instances.items()):
            for port, entry, kind in self.handlers(info):
                if kind != SyncKind.ASYNC:
                    continue
                via_array: Set[str] = set()
                counts = self._count(graph, name, entry, set(), via_array)
                for target, messages in sorted(counts.items()):
                    target_info = graph.instances.get(target)
                    if target_info is None or target_info.queue_size is None:
                        continue
                    if messages <= target_info.queue_size:
                        continue

                    # Only a self-enqueue is a proof. When the target is another
                    # instance it drains on its own thread while this handler is
                    # still running, so "more messages than the queue holds"
                    # says nothing about whether they are ever queued at once.
                    # A count that reached the target through a port array wider
                    # than one is an upper bound, not a proof: the array is
                    # routed at run time and only one entry fires.
                    provable = target == name and target not in via_array
                    behavior = target_info.port_queue_full.get(port, "assert")
                    if provable:
                        code = rules.FTA_QUEUE_SELF_ENQUEUE
                        message = (
                            f"One message on {name}.{port} can enqueue {messages} "
                            f"messages back onto {name}'s own queue "
                            f"(holds {target_info.queue_size})."
                        )
                    else:
                        code = rules.FTA_QUEUE_FANOUT
                        message = (
                            f"One message on {name}.{port} fans out to {messages} "
                            f"messages onto {target} (holds {target_info.queue_size})."
                        )
                    findings.append(
                        self.finding(
                            severity=Severity.ERROR if provable else Severity.INFO,
                            subject=target,
                            code=code,
                            message=message,
                            evidence=[
                                f"stimulus: {name}.{port} (handler {entry})",
                                f"fan-out: {messages} vs queue {target_info.queue_size}",
                                f"policy: {behavior}",
                            ],
                        )
                    )
        return findings

    def _count(
        self, graph, instance, entry, seen, via_array, depth=0
    ) -> Dict[str, int]:
        """Messages one stimulus lands on each queue, following sync hops.

        Returns ``{target instance: message count}``. Hops are grouped by the
        output port they leave through so a run-time-routed *array* port - one
        the handler invokes with a single computed index, ``arrayOut_out(i,
        ..)`` - is sized by the one index that fires, not by every wired index.
        Only an array driven in a loop (``looped_ports``) fans out to them all.
        """
        node = (instance, entry)
        if node in seen or depth > 12:
            return {}
        seen = seen | {node}
        info = graph.instances.get(instance)
        if info is None:
            return {}

        # Output arrays this handler drives in a loop: every wired index fires.
        looped = set(graph.flow.facet(info.component_name, entry, "looped_ports"))

        by_port: Dict[str, List[Tuple[object, object, object]]] = {}
        for source, dest, dest_info, kind in graph.outward_hops(instance, entry):
            by_port.setdefault(source.port, []).append((dest, dest_info, kind))

        total: Dict[str, int] = {}
        for port, hops in by_port.items():
            wide = info.port_sizes.get(port, 1) > 1
            # A single computed index picks one wired entry at run time; a loop
            # over the array reaches them all. Non-array ports have one dest.
            single_index = wide and port not in looped
            per_dest: List[Dict[str, int]] = []
            for dest, dest_info, kind in hops:
                if wide:
                    via_array.add(dest.instance)
                sub: Dict[str, int] = {}
                if kind == SyncKind.ASYNC:
                    # One wired connection is one message; the array width is
                    # already the number of destinations, so do not multiply.
                    sub[dest.instance] = 1
                else:
                    for nxt in dest_info.flow_entries(dest.port, kind):
                        self._merge_add(
                            sub,
                            self._count(
                                graph, dest.instance, nxt, seen, via_array, depth + 1
                            ),
                        )
                per_dest.append(sub)
            # Single index: the worst one entry can do to any one queue (max),
            # not the sum over entries only one of which fires. Loop / non-array:
            # every entry fires, so sum them.
            merged = self._merge(per_dest, take_max=single_index)
            self._merge_add(total, merged)
        return total

    @staticmethod
    def _merge_add(acc: Dict[str, int], other: Dict[str, int]) -> None:
        for target, count in other.items():
            acc[target] = acc.get(target, 0) + count

    @staticmethod
    def _merge(dicts: List[Dict[str, int]], take_max: bool) -> Dict[str, int]:
        out: Dict[str, int] = {}
        for d in dicts:
            for target, count in d.items():
                out[target] = (
                    max(out.get(target, 0), count)
                    if take_max
                    else out.get(target, 0) + count
                )
        return out


# ----------------------------------------------------------------------
# 12 - command and telemetry completeness
# ----------------------------------------------------------------------


class CommandTelemetryPaths(Check):
    """Ports a deployment needs wired, that fpp-check does not require"""

    id = "cmd-tlm-paths"
    name = "Command and telemetry paths"

    def run(self, graph: TopologyGraph) -> List[Finding]:
        findings: List[Finding] = []
        for name, info in sorted(graph.instances.items()):
            connected = graph.connected_inputs()

            if (
                info.command_kinds
                and info.cmd_port
                and str(PortKey(name, info.cmd_port)) not in connected
            ):
                    findings.append(
                        self.finding(
                            severity=Severity.ERROR,
                            subject=f"{name}.{info.cmd_port}",
                            code=rules.FTA_CMD_PORT_UNWIRED,
                            message=(
                                f"{name} defines {len(info.command_kinds)} "
                                f"command(s) but its command port is unconnected."
                            ),
                            evidence=[f"commands defined: {len(info.command_kinds)}"],
                        )
                    )

            for type_name, label, severity, code in (
                (TIME_TYPE, "time", Severity.WARNING, rules.FTA_TIME_PORT_UNWIRED),
                (LOG_TYPE, "event", Severity.INFO, rules.FTA_EVENT_PORT_UNWIRED),
                (TLM_TYPE, "telemetry", Severity.INFO, rules.FTA_TLM_PORT_UNWIRED),
            ):
                for port in self.ports_of_type(info, type_name):
                    if port not in info.output_ports:
                        continue
                    if graph.destinations(name, port):
                        continue
                    detail = (
                        "every event and channel is timestamped zero"
                        if type_name == TIME_TYPE
                        else f"its {label} output goes nowhere"
                    )
                    findings.append(
                        self.finding(
                            severity=severity,
                            subject=f"{name}.{port}",
                            code=code,
                            message=f"{label.capitalize()} port unconnected: {detail}.",
                            evidence=[f"unconnected {label} port: {port}"],
                        )
                    )
        return findings


# ----------------------------------------------------------------------
# 13 - CPU affinity
# ----------------------------------------------------------------------


class CpuAffinity(Check):
    """Mutexes contended by threads pinned to different CPUs run truly parallel"""

    id = "cpu-affinity"
    name = "CPU affinity"
    # Needs to know which threads reach the mutex
    requires_flow = True

    def run(self, graph: TopologyGraph) -> List[Finding]:
        findings: List[Finding] = []
        for name, info in sorted(graph.instances.items()):
            guarded = info.guarded_entries()
            if not guarded:
                continue
            pinned: Dict[int, Set[str]] = {}
            wildcard: Set[str] = set()
            for port in guarded:
                for origin in graph.threads_reaching(PortKey(name, port)):
                    # Resolve the holder through the shared parser: a spawned
                    # Os::Task origin (<thread:inst:routine>) must map to inst, or
                    # its pin/default-affinity is lost (the old bug that left this
                    # check a structural zero).
                    inst = origin_instance(origin)
                    if inst is None:
                        continue
                    holder = graph.instances.get(inst)
                    if holder is None:
                        continue
                    if holder.cpu is None:
                        # Default affinity: the scheduler may place this thread on
                        # any core - a wildcard that can co-run with a pinned one.
                        wildcard.add(origin)
                    else:
                        pinned.setdefault(holder.cpu, set()).add(origin)
            # Genuine parallel execution needs either two different pinned cores,
            # or one pinned core plus a default-affinity thread the scheduler can
            # run on any other core. Two default-affinity threads with no explicit
            # pin are the plain scheduler default, not an affinity fact, so the
            # check stays silent for them (it only raises confidence, never lowers
            # it). Requiring 2 distinct pins was a guaranteed zero on a deployment
            # that pins one rate group and leaves everything else default.
            distinct_pins = len(pinned)
            if not (distinct_pins >= 2 or (distinct_pins >= 1 and wildcard)):
                continue

            evidence = [
                f"cpu {cpu}: {', '.join(_thread_label(o) for o in sorted(origins))}"
                for cpu, origins in sorted(pinned.items())
            ]
            if wildcard:
                evidence.append(f"default affinity (any cpu): {_thread_list(wildcard)}")

            if distinct_pins >= 2:
                message = (
                    f"{name}'s mutex is contended by threads pinned to "
                    f"{distinct_pins} different CPUs."
                )
            else:
                cpu = next(iter(sorted(pinned)))
                message = (
                    f"{name}'s mutex is taken by a thread pinned to CPU {cpu} and "
                    f"by default-affinity thread(s) the scheduler can place on any "
                    f"other core, so they can contend in genuine parallel."
                )
            findings.append(
                self.finding(
                    severity=Severity.INFO,
                    subject=name,
                    code=rules.FTA_CPU_AFFINITY,
                    message=message,
                    evidence=evidence,
                )
            )
        return findings


# ----------------------------------------------------------------------
# 14 - declared-but-dead telemetry and events
# ----------------------------------------------------------------------


class DeadTelemetry(Check):
    """Telemetry channels never written and events never emitted in the C++.

    A declared ``telemetry Foo: T`` generates ``tlmWrite_Foo``; a declared
    ``event Bar`` generates ``log_<severity>_Bar``. A channel nothing ever writes
    leaves ground a value that never updates; an event never logged can never
    fire. Both are latent defects - the dictionary advertises data the flight
    software never produces - so this is a warning, not an error: nothing
    crashes, but the ground picture is silently wrong.

    "Anywhere in the component" is the right scope, not "in a port handler":
    telemetry and events are routinely emitted from FPP lifecycle hooks
    (parametersLoaded, parameterUpdated) and the helpers they call, which are not
    port handlers. So the written/emitted set is the whole-component union the
    extractor aggregates across every method (component_facet), and a channel
    outside it is genuinely dead.

    Opacity is not a false-positive risk here, unlike the port-reachability
    checks: tlmWrite_/log_ are always direct named calls, captured even in an
    otherwise-opaque body. Only a component the C++ analysis never covered is
    skipped - claiming its channels are dead would be a guess, not a finding.
    """

    id = "dead-telemetry"
    name = "Dead telemetry and events"
    requires_flow = True

    def run(self, graph: TopologyGraph) -> List[Finding]:
        findings: List[Finding] = []
        for name, info in sorted(graph.instances.items()):
            channels = info.declared_channels()
            events = info.declared_events()
            if not channels and not events:
                continue
            component = info.component_name
            if not graph.flow.has_component(component):
                continue  # C++ not analyzed for this component: cannot judge
            written = set(graph.flow.component_facet(component, "tlm_writes"))
            logged = set(graph.flow.component_facet(component, "events_emitted"))

            for channel in channels:
                if channel in written:
                    continue
                findings.append(
                    self.finding(
                        severity=Severity.WARNING,
                        subject=f"{name}.{channel}",
                        code=rules.FTA_DEAD_CHANNEL,
                        message=(
                            f"{name} declares telemetry channel {channel}, but "
                            f"nothing calls tlmWrite_{channel} anywhere in its C++."
                        ),
                        evidence=[f"no call to tlmWrite_{channel}"],
                        category="dead-channel",
                    )
                )
            for event in events:
                if event in logged:
                    continue
                findings.append(
                    self.finding(
                        severity=Severity.WARNING,
                        subject=f"{name}.{event}",
                        code=rules.FTA_DEAD_EVENT,
                        message=(
                            f"{name} declares event {event}, but nothing logs it "
                            f"anywhere in its C++."
                        ),
                        evidence=[f"no log call for {event}"],
                        category="dead-event",
                    )
                )
        return findings


# ----------------------------------------------------------------------
# 15 - undocumented interface elements
# ----------------------------------------------------------------------


class UndocumentedInterface(Check):
    """Params, commands, telemetry channels and events with no FPP doc annotation.

    An FPP declaration can carry an ``@`` doc comment (``@ Commanded thrust ...``
    above a ``param``); one that does not reaches the dictionary and the ground
    with no description. This is documentation hygiene, not a runtime defect, so
    every finding is INFO.

    Documentation is a component-*type* property - every instance of a type
    shares the same declarations - so this reports once per component type and
    element, never once per instance (a type with 27 instances is still one
    undocumented ``param X``). It reads only the FPP model, so ``requires_flow``
    is False and it runs even without the C++ analysis.
    """

    id = "undocumented-interface"
    name = "Undocumented interface element"
    requires_flow = False

    _CODES = {
        "param": rules.FTA_UNDOCUMENTED_PARAM,
        "command": rules.FTA_UNDOCUMENTED_COMMAND,
        "telemetry": rules.FTA_UNDOCUMENTED_TELEMETRY,
        "event": rules.FTA_UNDOCUMENTED_EVENT,
    }

    def run(self, graph: TopologyGraph) -> List[Finding]:
        findings: List[Finding] = []
        # Report per component type: the first instance of each type is enough,
        # since the annotations are identical across instances.
        seen: Set[str] = set()
        for name, info in sorted(graph.instances.items()):
            component = info.component_name or name
            if component in seen:
                continue
            seen.add(component)
            for kind, element, annotation in sorted(info.interface_elements()):
                if annotation:
                    continue
                findings.append(
                    self.finding(
                        severity=Severity.INFO,
                        subject=f"{component}.{element}",
                        code=self._CODES[kind],
                        message=(
                            f"{component} {kind} {element} has no FPP doc "
                            f"annotation (@ comment)."
                        ),
                        evidence=[f"undocumented {kind}: {element}"],
                        category=f"undocumented-{kind}",
                    )
                )
        return findings


# ----------------------------------------------------------------------
# 16 - dynamic (heap) allocation
# ----------------------------------------------------------------------


class DynamicAllocation(Check):
    """Dynamic (heap) allocations in component C++ - a flight-software audit.

    FSW generally forbids heap allocation off the init path: a runtime
    new/delete/malloc/free/make_unique can fragment or exhaust the heap over a
    long mission, and its latency/failure is unbounded and hard to test.
    Allocation at *initialization* (buffer pools, work queues set up once in a
    constructor / init* / configure*) is routine, so it is separated out.

    The extractor records every allocation site in the component's C++ (the
    whole-component ``allocations`` aggregate) and, per handler/task, the sites
    reachable in its call closure. A site reachable from any runtime entry point -
    a port/command handler, a parameter hook, or a spawned task, and their
    transitive callees - is a runtime hazard (WARNING); a site that surfaces only
    in the aggregate (reached solely from construction/init/configure) is
    informational (INFO). Placement-new is in-place construction, not a heap
    allocation, so the extractor never records it.

    Allocations are a component-*type* property (identical C++ across instances),
    so this reports once per component type, like the undocumented-interface
    check - not once per instance.
    """

    id = "dynamic-allocation"
    name = "Dynamic (heap) allocation"
    # The runtime-vs-init split walks the per-handler C++ call closures.
    requires_flow = True

    @staticmethod
    def _site_key(site: dict) -> Tuple[str, int, str]:
        return (site.get("file", ""), site.get("line", 0), site.get("kind", ""))

    @staticmethod
    def _location(site: dict) -> str:
        """A readable ``basename:line`` for the message (full path is noise)."""
        return f"{site.get('file', '').rsplit('/', 1)[-1]}:{site.get('line', 0)}"

    def run(self, graph: TopologyGraph) -> List[Finding]:
        findings: List[Finding] = []
        seen: Set[str] = set()
        for name, info in sorted(graph.instances.items()):
            component = info.component_name or name
            if component in seen:
                continue
            # The C++ was not analyzed for this component: claiming it never
            # allocates would be a guess, not a finding (as dead-telemetry does).
            if not graph.flow.has_component(component):
                continue
            seen.add(component)

            all_sites = graph.flow.component_facet(component, "allocations")
            if not all_sites:
                continue

            # Sites reachable from any runtime entry point (a handler / task and
            # its transitive callees). Constructors and init*/configure* are not
            # handler entries, so a site only they reach stays out of this set.
            runtime: Set[Tuple[str, int, str]] = set()
            for entry in graph.flow.handler_entries(component):
                for site in graph.flow.facet(component, entry, "allocations"):
                    runtime.add(self._site_key(site))
            for task in graph.flow.tasks_for(component):
                for site in task.get("allocations", []):
                    runtime.add(self._site_key(site))

            for site in all_sites:
                kind = site.get("kind", "")
                method = site.get("method", "")
                loc = self._location(site)
                if self._site_key(site) in runtime:
                    findings.append(
                        self.finding(
                            severity=Severity.WARNING,
                            subject=f"{component}.{method}",
                            code=rules.FTA_DYNAMIC_ALLOC_RUNTIME,
                            message=(
                                f"Runtime heap allocation ({kind}) at {loc}, "
                                f"reachable from a handler/task path."
                            ),
                            evidence=[
                                f"kind: {kind}",
                                f"site: {loc}",
                                f"method: {method}",
                            ],
                            category="runtime",
                        )
                    )
                else:
                    findings.append(
                        self.finding(
                            severity=Severity.INFO,
                            subject=f"{component}.{method}",
                            code=rules.FTA_DYNAMIC_ALLOC_INIT,
                            message=(
                                f"Init-time heap allocation ({kind}) at {loc}; "
                                f"reached only at construction/init."
                            ),
                            evidence=[
                                f"kind: {kind}",
                                f"site: {loc}",
                                f"method: {method}",
                            ],
                            category="construction",
                        )
                    )
        return findings


#: Every check, in the order they are reported
CHECKS: List[Check] = [
    PriorityInversionWindow(),
    UnconnectedPort(),
    DisconnectedInstance(),
    SyncCycle(),
    PingCoverage(),
    DataRace(),
    SingleThreadPort(),
    BufferOwnership(),
    StackDepth(),
    RateGroupMutexSharing(),
    FatalPath(),
    QueueFanout(),
    CommandTelemetryPaths(),
    CpuAffinity(),
    DeadTelemetry(),
    UndocumentedInterface(),
    DynamicAllocation(),
]


def run_checks(
    graph: TopologyGraph, selected: Optional[Set[str]] = None
) -> Tuple[List[Finding], List[str]]:
    """Run the selected checks over one graph

    :returns: (findings, notes about checks that were skipped)
    """
    findings: List[Finding] = []
    skipped: List[str] = []
    for check in CHECKS:
        if selected and check.id not in selected:
            continue
        # Skip only when there is no flow map and the caller has not opted into
        # the over-approximation. In permissive mode the caller has explicitly
        # accepted "every handler may call every output port", so run and let
        # the results carry that caveat.
        if check.requires_flow and graph.flow.is_empty and graph.flow.strict:
            skipped.append(
                f"{check.id}: needs C++ call-flow analysis "
                f"(or --permissive to accept the over-approximation)"
            )
            continue
        try:
            findings.extend(check.run(graph))
        except Exception as e:  # pragma: no cover - one check must not kill the run
            logger.error(f"check {check.id} failed: {e}")
            skipped.append(f"{check.id}: failed with {type(e).__name__}: {e}")
    return findings, skipped
