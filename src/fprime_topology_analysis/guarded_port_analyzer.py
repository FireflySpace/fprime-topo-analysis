#!/usr/bin/env python3
# PYTHON_ARGCOMPLETE_OK
"""
Guarded Port Deadlock Analyzer

Analyzes an F' topology for lock-ordering hazards between guarded ports.

Every F' component instance owns exactly one guarded-port mutex
(``m_guardedPortMutex``). The generated ``*_handlerBase`` for a guarded input
port locks that mutex, calls the user handler, and only then unlocks it, so any
port the handler invokes is invoked *while the mutex is held*. When such a call
is synchronous it runs on the caller's thread and may lock a second component's
mutex, producing a nested lock acquisition.

This tool reconstructs those nested acquisitions from the topology and reports
lock-order cycles:

* ``SELF_DEADLOCK`` - one synchronous chain re-enters a mutex it already holds.
  ``Os::Mutex`` is not recursive, so this hangs unconditionally once the chain
  is taken.
* ``ABBA`` - a lock-order cycle two distinct real threads can drive in opposite
  orders: one thread takes A-then-B while another takes B-then-A. "Real" means a
  ``<thread:...>`` origin (an active/queued instance's own thread).
* ``LOCK_ORDER_ABBA`` - the same, for a cycle that spans more than the
  guarded-port mutex.
* ``ATOMIC_REENTRANT`` - a single full-expression double-locks one mutex-backed
  ``Utils::Atomic``.

A cycle that no two distinct real threads are known to drive in opposite orders
(only one thread reaches it, or its only other attribution is ``<unknown>``) is
latent, not a current hazard, and is *not reported*. It becomes a real ABBA only
once a second thread reaches either side.

The lock-order graph's nodes are **all** the locks a synchronous chain can hold,
so a cycle through any mix of them is a deadlock:

* the implicit per-component guarded-port mutex (``m_guardedPortMutex``);
* an explicit ``Os::Mutex`` member a handler locks itself (from the extractor's
  ``locks_taken``), held across the handler's synchronous subtree;
* the parameter framework lock ``m_paramLock`` - held across ``parameterUpdated``
  / ``parametersLoaded`` (so a hook that calls out to a guarded port is an edge)
  and taken briefly by ``paramGet_<NAME>`` (so a handler reading a parameter is
  an edge to it);
* a mutex-backed ``Utils::Atomic`` handle (``operator()`` / ``operator->``): a
  call made while the handle is alive runs with the atomic's mutex held.
"""

import sys
import argparse
import json
import logging
from collections import Counter
from enum import Enum
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple
from dataclasses import dataclass, field

from . import cli, rules
from .port_flow import UnresolvedFlowError
from .topology_graph import (
    STOP,
    THREAD_ORIGIN_PREFIX,
    UNKNOWN_THREAD,
    Hop,
    InstanceInfo,
    PortKey,
    Severity,
    SyncKind,
    TopologyGraph,
)

logger = logging.getLogger(__name__)

# Traversal bounds. A pathological topology can otherwise blow up: the search
# state includes the held-lock stack, which is exponential in the worst case.
DEFAULT_MAX_LOCK_DEPTH = 8
DEFAULT_MAX_STATES = 500000
DEFAULT_MAX_CYCLES = 50


class FindingKind(Enum):
    SELF_DEADLOCK = "SELF_DEADLOCK"
    ABBA = "ABBA"
    ABBA_SINGLE_THREAD = "ABBA_SINGLE_THREAD"
    # A cycle spanning more than the guarded-port mutex (explicit Os::Mutex,
    # m_paramLock, or a Utils::Atomic handle).
    LOCK_ORDER_ABBA = "LOCK_ORDER_ABBA"
    # Two locked handles on one mutex-backed atomic in a single full-expression.
    ATOMIC_REENTRANT = "ATOMIC_REENTRANT"

    def __str__(self):
        return self.value


class LockKind(Enum):
    """What a lock-order-graph node is - which lock the component holds.

    The graph's nodes are all the locks a synchronous chain can hold, not only
    the implicit guarded-port mutex, so a cycle through any mix of them is a
    deadlock.
    """

    #: The implicit per-component guarded-port mutex (m_guardedPortMutex).
    GUARDED = "guarded"
    #: An explicit Os::Mutex member the handler locks itself.
    MUTEX = "mutex"
    #: The parameter framework lock (m_paramLock), held across parameterUpdated /
    #: parametersLoaded and taken briefly by paramGet_<NAME>.
    PARAM = "param"
    #: A mutex-backed Utils::Atomic's internal mutex, held by a locked handle.
    ATOMIC = "atomic"

    def __str__(self):
        return self.value


#: The stable FTA rule code per reported finding kind (single-thread cycles are
#: latent and never reported, so they need none).
KIND_CODE = {
    FindingKind.SELF_DEADLOCK: rules.FTA_GUARDED_SELF,
    FindingKind.ABBA: rules.FTA_GUARDED_ABBA,
    FindingKind.LOCK_ORDER_ABBA: rules.FTA_LOCK_ORDER_ABBA,
    FindingKind.ATOMIC_REENTRANT: rules.FTA_ATOMIC_REENTRANT,
}


@dataclass
class EdgeWitness:
    """One entry point whose chain produces a lock-order edge."""

    entry: PortKey
    witness: List[str] = field(default_factory=list)
    threads: Set[str] = field(default_factory=set)


@dataclass
class LockEdge:
    """``holder`` is held while ``acquired`` is locked"""

    holder: str
    acquired: str
    # The guarded input port whose handler was running when the chain started
    entry: PortKey
    # Human readable hop-by-hop witness, e.g. "a.out -> b.gIn [guarded]"
    witness: List[str] = field(default_factory=list)
    threads: Set[str] = field(default_factory=set)
    # Every entry that produces this ordering, keyed by str(entry), each with
    # its own shortest witness and threads. Lets the report pick a witness
    # driven by the thread that makes an ABBA cross-thread, not a coincidental
    # shared one.
    occurrences: Dict[str, EdgeWitness] = field(default_factory=dict)

    @property
    def key(self) -> Tuple[str, str]:
        return (self.holder, self.acquired)

    def add_occurrence(self, entry: PortKey, witness: List[str], threads: Set[str]) -> None:
        existing = self.occurrences.get(str(entry))
        if existing is None or len(witness) < len(existing.witness):
            self.occurrences[str(entry)] = EdgeWitness(
                entry=entry, witness=list(witness), threads=set(threads)
            )


@dataclass
class Finding:
    kind: FindingKind
    severity: Severity
    cycle: List[str]
    edges: List[LockEdge]
    detail: str = ""


class GuardedPortAnalyzer:
    """Builds and checks the guarded-mutex lock-order graph of a topology"""

    def __init__(
        self,
        graph: TopologyGraph,
        max_lock_depth: int = DEFAULT_MAX_LOCK_DEPTH,
        max_states: int = DEFAULT_MAX_STATES,
        max_cycles: int = DEFAULT_MAX_CYCLES,
        suppressions: Optional[Set[Tuple[str, str]]] = None,
        show_call_chains: bool = False,
    ):
        #: A loaded graph. The analyzer is policy over it and never reads the
        #: model itself, so every analysis sees the same topology.
        self.graph = graph
        self.max_lock_depth = max_lock_depth
        self.max_states = max_states
        self.max_cycles = max_cycles
        self.suppressions = suppressions or set()
        # Attach each edge's source-thread -> entry call chains to the report.
        self.show_call_chains = show_call_chains
        # (holder, acquired) -> representative edge
        self.lock_edges: Dict[Tuple[str, str], LockEdge] = {}
        # lock-node id -> its LockKind, for reporting which locks a cycle spans
        self.lock_kinds: Dict[str, LockKind] = {}
        # Connected input ports, cached once the lock graph build begins.
        self._connected: Set[str] = set()
        self.findings: List[Finding] = []
        self.truncated = False

    @property
    def instances(self) -> Dict[str, InstanceInfo]:
        """Component instances, indexed by qualified name"""
        return self.graph.instances

    @property
    def connections(self) -> Dict[str, List[PortKey]]:
        """Topology connections, indexed by source port"""
        return self.graph.connections

    # ------------------------------------------------------------------
    # Thread-origin propagation
    # ------------------------------------------------------------------

    def _entry_threads(self, entry: PortKey) -> Set[str]:
        """Thread origins that can invoke a guarded entry port.

        Computed by TopologyGraph, which owns thread-origin propagation so the
        analyses cannot disagree about which threads reach a port.
        """
        return self.graph.threads_reaching(entry)

    # ------------------------------------------------------------------
    # Lock-order graph
    # ------------------------------------------------------------------

    # ------------------------------------------------------------------
    # Lock-node identity
    # ------------------------------------------------------------------

    @staticmethod
    def _member_name(qualified: str) -> str:
        """The bare field name of a ``Owner::field`` member."""
        return qualified.rsplit("::", 1)[-1]

    def _lock_id(self, kind: LockKind, instance: str, member: str = "") -> str:
        """The graph node id for one lock, registering its kind for reporting.

        The guarded-port mutex keeps the bare instance name as its id, so the
        guarded-only graph (and its callers) is unchanged; the other kinds use a
        space-marked suffix that cannot collide with an instance name or a port.
        """
        if kind == LockKind.GUARDED:
            lid = instance
        elif kind == LockKind.PARAM:
            lid = f"{instance} <param>"
        elif kind == LockKind.MUTEX:
            lid = f"{instance} mutex:{self._member_name(member)}"
        else:  # ATOMIC
            lid = f"{instance} atomic:{self._member_name(member)}"
        self.lock_kinds[lid] = kind
        return lid

    def _flow_entries(self, info: InstanceInfo, port: str) -> Set[str]:
        """Every flow-map handler behind an input port, across its dispatch kinds."""
        entries: Set[str] = set()
        for kind in info.input_ports.get(port, set()):
            entries.update(info.flow_entries(port, kind))
        return entries

    def _entry_mutexes(self, instance: str, component: str, flow_entries: Set[str]) -> List[str]:
        """Explicit Os::Mutex members a set of handlers lock, as lock ids."""
        members: Set[str] = set()
        for entry in flow_entries:
            members.update(self.graph.flow.facet(component, entry, "locks_taken"))
        return [self._lock_id(LockKind.MUTEX, instance, m) for m in sorted(members)]

    def _entry_reads_param(self, component: str, flow_entries: Set[str]) -> bool:
        return any(
            self.graph.flow.handler_reads_param(component, entry)
            for entry in flow_entries
        )

    # ------------------------------------------------------------------
    # Lock-order graph
    # ------------------------------------------------------------------

    def build_lock_graph(self) -> None:
        """Walk every lock-holding entry point, recording nested acquisitions.

        The held-lock model (component_call_graph) gives each lock a real held
        SPAN. Only a guarded input-port handler holds a lock across its WHOLE
        synchronous subtree (the framework locks the guarded mutex around the
        handler), so the main walk is seeded from guarded entries and threads that
        mutex forward. Every other held lock - an explicit Os::Mutex, a
        Utils::Atomic handle, a this->lock() span - is held only over its lexical
        extent, so it is seeded from exactly the output ports the model records
        inside that span (``_walk_lock_scopes``), never across the whole subtree.
        An explicit mutex acquired on a hop still records a holder->mutex edge (it
        is taken while the guarded mutex is held) but is not threaded forward; its
        own outward span is seeded separately. The parameter lock is leaf-only:
        paramGet takes it briefly under whatever is held, and F' releases it before
        calling parameterUpdated, so it never holds anything across an out-call.
        """
        budget = [self.max_states]
        self._connected = self.graph.connected_inputs()
        for name in sorted(self.instances):
            info = self.instances[name]
            guarded_ports = set(info.guarded_entries())
            for port_name in sorted(info.input_ports):
                entry = PortKey(name, port_name)
                # Nothing drives an unconnected entry, so its handler never runs
                # and it starts no real lock chain.
                if str(entry) not in self._connected:
                    continue
                # Only a guarded handler holds a mutex across its whole subtree.
                # A plain sync/async handler's explicit spans are seeded by
                # _walk_lock_scopes from the ports actually inside them.
                if port_name not in guarded_ports:
                    continue
                flow_entries = self._flow_entries(info, port_name)
                self._seed_walk(
                    entry=entry,
                    flow_entries=flow_entries,
                    guarded=True,
                    mutexes=self._entry_mutexes(name, info.component_name, flow_entries),
                    reads_param=self._entry_reads_param(info.component_name, flow_entries),
                    base_held=(),
                    threads=self._entry_threads(entry),
                    budget=budget,
                )
            self._walk_lock_scopes(name, info, budget)

    def _seed_walk(
        self,
        entry: PortKey,
        flow_entries: Set[str],
        guarded: bool,
        mutexes: List[str],
        reads_param: bool,
        base_held: Tuple[str, ...],
        threads: Set[str],
        budget: List[int],
    ) -> None:
        """Seed a handler's own held locks and descend its synchronous chains.

        ``base_held`` are locks already held when this handler is entered (e.g. a
        Utils::Atomic handle held by the caller). ``own`` are the locks this
        handler acquires itself. Each ``base_held`` lock is held while each
        ``own`` lock is acquired, and the guarded mutex is held while an explicit
        Os::Mutex it also locks is taken; a paramGet is a leaf acquisition of the
        parameter lock under whatever is held.

        An explicit mutex the handler takes is recorded as an acquisition edge
        (base_held / guarded -> mutex) but is NOT threaded forward: its own held
        span reaches only the ports ``_walk_lock_scopes`` seeds, not the rest of
        the subtree. Only ``base_held`` and the guarded mutex are threaded.
        """
        name = entry.instance
        label = [f"{entry} [entry]"]
        guarded_id = self._lock_id(LockKind.GUARDED, name) if guarded else None
        threaded: List[str] = [guarded_id] if guarded_id else []

        # base_held is held while this handler's own locks (guarded + explicit
        # mutexes) are acquired; the guarded mutex is held while an explicit mutex
        # is acquired too.
        for holder in base_held:
            for lk in ([guarded_id] if guarded_id else []) + list(mutexes):
                if holder != lk:
                    self._record_edge(holder, lk, entry, label, threads)
        if guarded_id is not None:
            for lk in mutexes:
                self._record_edge(guarded_id, lk, entry, label, threads)
        if reads_param:
            param = self._lock_id(LockKind.PARAM, name)
            for holder in (*base_held, *threaded, *mutexes):
                if holder != param:
                    self._record_edge(holder, param, entry, label, threads)

        # Thread only base_held + the guarded mutex; explicit mutexes are held
        # over their own spans, seeded separately, so they are not carried here.
        initial = tuple(dict.fromkeys((*base_held, *threaded)))
        on_hop = self._on_hop(entry, threads)
        for flow_entry in sorted(flow_entries):
            self.truncated |= self.graph.walk_handler(
                entry=entry,
                flow_entry=flow_entry,
                on_hop=on_hop,
                initial_state=initial,
                state_key=frozenset,
                budget=budget,
            )

    def _model_lock_node(self, instance: str, model_lock_id: str) -> Optional[str]:
        """Map a held-lock model id (``<guarded>`` / ``mutex:<m>`` / ``atomic:<m>``)
        to this instance's lock-order-graph node id, registering its kind."""
        if model_lock_id == "<guarded>":
            return self._lock_id(LockKind.GUARDED, instance)
        kind_str, _, member = model_lock_id.partition(":")
        if kind_str == "mutex" and member:
            return self._lock_id(LockKind.MUTEX, instance, member)
        if kind_str == "atomic" and member:
            return self._lock_id(LockKind.ATOMIC, instance, member)
        return None

    def _reachable_flow_entries(self, name: str, info: InstanceInfo):
        """Yield ``(entry, flow_entry, threads)`` for every reachable handler.

        Covers connected input-port handlers and the parameter hooks; used to find
        Utils::Atomic handle scopes and re-entrant double-locks wherever they run.
        """
        seen: Set[Tuple[str, str]] = set()
        for port_name in sorted(info.input_ports):
            entry = PortKey(name, port_name)
            if str(entry) not in self._connected:
                continue
            threads = self._entry_threads(entry)
            for flow_entry in sorted(self._flow_entries(info, port_name)):
                if (str(entry), flow_entry) not in seen:
                    seen.add((str(entry), flow_entry))
                    yield entry, flow_entry, threads
        if info.cmd_port is not None:
            entry = PortKey(name, info.cmd_port)
            threads = self._entry_threads(entry)
            for hook in ("param:updated", "param:loaded"):
                if self.graph.flow.is_precise(info.component_name, hook):
                    yield entry, hook, threads

    def _walk_lock_scopes(self, name: str, info: InstanceInfo, budget: List[int]) -> None:
        """Seed edges for the ports each held lock actually covers.

        The held-lock model records, per handler and per lock (explicit Os::Mutex,
        Utils::Atomic handle, or a this->lock() guarded span), the output ports
        invoked while that lock is held over its real lexical extent. Each such
        call reaches a destination while the lock is held, so it is entered with
        that lock as ``base_held`` - the precise span, not the whole subtree. Also
        records same-body nested-lock acquisitions.
        """
        component = info.component_name
        for _entry, flow_entry, threads in self._reachable_flow_entries(name, info):
            scoped = self.graph.flow.scoped_ports(component, flow_entry)
            for model_lock_id, ports in sorted(scoped.items()):
                lock_node = self._model_lock_node(name, model_lock_id)
                if lock_node is None:
                    continue
                for out_port in sorted(ports):
                    for dest in self.graph.destinations(name, out_port):
                        self._seed_from_scope(lock_node, dest, threads, budget)
            for pair in self.graph.flow.nested_locks(component, flow_entry):
                holder = self._model_lock_node(name, pair[0])
                acquired = self._model_lock_node(name, pair[1])
                if holder is not None and acquired is not None:
                    self._record_edge(
                        holder,
                        acquired,
                        PortKey(name, flow_entry),
                        [f"{name}.{flow_entry} [nested lock]"],
                        threads,
                    )

    def _seed_from_scope(
        self, lock_node: str, dest: PortKey, threads: Set[str], budget: List[int]
    ) -> None:
        """Enter ``dest`` with ``lock_node`` held, recording the edges. The lock is
        held across the out-call and the destination's whole synchronous subtree,
        so it is threaded forward from here (unlike a mutex merely acquired on a
        hop, which is span-scoped and seeded from its own ports)."""
        dest_info = self.instances.get(dest.instance)
        if dest_info is None:
            return
        kinds = dest_info.input_ports.get(dest.port, set())
        # An async destination queues the message; the held lock is released
        # before it is serviced, so it does not nest.
        if kinds and all(kind == SyncKind.ASYNC for kind in kinds):
            return
        guarded = SyncKind.GUARDED in kinds
        flow_entries = self._flow_entries(dest_info, dest.port)
        mutexes = self._entry_mutexes(dest.instance, dest_info.component_name, flow_entries)
        self._seed_walk(
            entry=dest,
            flow_entries=flow_entries,
            guarded=guarded,
            mutexes=mutexes,
            reads_param=self._entry_reads_param(dest_info.component_name, flow_entries),
            base_held=(lock_node,),
            threads=threads,
            budget=budget,
        )

    def _hop_mutexes(self, hop: Hop) -> List[str]:
        """The explicit Os::Mutex members the destination handler acquires on one
        synchronous hop (its ``locks_taken``), as lock ids. Guarded is handled
        separately (it alone is threaded across the subtree)."""
        acquired: List[str] = []
        dest_info = self.instances.get(hop.dest.instance)
        if dest_info is not None:
            for flow_entry in dest_info.flow_entries(hop.dest.port, hop.kind):
                acquired.extend(
                    self._lock_id(LockKind.MUTEX, hop.dest.instance, member)
                    for member in self.graph.flow.facet(
                        dest_info.component_name, flow_entry, "locks_taken"
                    )
                )
        return list(dict.fromkeys(acquired))

    def _hop_reads_param(self, hop: Hop) -> bool:
        dest_info = self.instances.get(hop.dest.instance)
        if dest_info is None:
            return False
        return any(
            self.graph.flow.handler_reads_param(dest_info.component_name, flow_entry)
            for flow_entry in dest_info.flow_entries(hop.dest.port, hop.kind)
        )

    def _on_hop(self, entry: PortKey, threads: Set[str]):
        """Build the lock policy callback for one entry point"""

        def on_hop(hop: Hop):
            held: Tuple[str, ...] = hop.state or ()

            if hop.kind == SyncKind.ASYNC:
                # The message is queued; the chain ends here and the caller's
                # locks are released before it is serviced.
                return STOP

            # Guarded self-deadlock: re-enter the destination's own guarded mutex.
            guarded_here = (
                self._lock_id(LockKind.GUARDED, hop.dest.instance)
                if hop.kind == SyncKind.GUARDED
                else None
            )
            if guarded_here is not None and guarded_here in held:
                self._record_self_deadlock(entry, hop.dest, held, hop.path, threads)
                return STOP

            # An explicit mutex the destination acquires is taken while the held
            # locks are held (a holder->mutex edge), but it is NOT threaded on:
            # its own held span reaches only the ports _walk_lock_scopes seeds.
            for lk in self._hop_mutexes(hop):
                if lk in held:
                    continue
                for holder in held:
                    self._record_edge(holder, lk, entry, hop.path, threads)

            # paramGet takes m_paramLock briefly (a leaf) under whatever is held.
            if self._hop_reads_param(hop):
                param = self._lock_id(LockKind.PARAM, hop.dest.instance)
                if param not in held:
                    for holder in held:
                        if holder != param:
                            self._record_edge(holder, param, entry, hop.path, threads)

            if guarded_here is None or guarded_here in held:
                # A pure sync passthrough (or a mutex-only / already-guarded hop):
                # the chain stays on this thread with the current threaded locks.
                return held

            for holder in held:
                self._record_edge(holder, guarded_here, entry, hop.path, threads)
            if len(held) >= self.max_lock_depth:
                logger.debug(
                    f"  Max lock depth {self.max_lock_depth} reached at {hop.dest}"
                )
                self.truncated = True
                return STOP
            return (*held, guarded_here)

        return on_hop

    def _record_edge(
        self,
        holder: str,
        acquired: str,
        entry: PortKey,
        path: List[str],
        threads: Set[str],
    ) -> None:
        """Record that lock ``holder`` is held while lock ``acquired`` is taken"""
        # A self-loop is not an ordering between two distinct locks; re-entering
        # the same lock is handled by the self-deadlock / re-entrant checks.
        if holder == acquired:
            return
        if (holder, acquired) in self.suppressions:
            return
        existing = self.lock_edges.get((holder, acquired))
        if existing is None:
            existing = LockEdge(
                holder=holder,
                acquired=acquired,
                entry=entry,
                witness=list(path),
                threads=set(threads),
            )
            self.lock_edges[(holder, acquired)] = existing
        else:
            existing.threads |= threads
            # Keep the shortest witness; it is the easiest one to read
            if len(path) < len(existing.witness):
                existing.witness = list(path)
                existing.entry = entry
        existing.add_occurrence(entry, path, threads)

    def _record_self_deadlock(
        self,
        entry: PortKey,
        dest: PortKey,
        held: Tuple[str, ...],
        path: List[str],
        threads: Set[str],
    ) -> None:
        """Record a chain that re-enters a guarded mutex it already holds"""
        if (dest.instance, dest.instance) in self.suppressions:
            return
        edge = LockEdge(
            holder=dest.instance,
            acquired=dest.instance,
            entry=entry,
            witness=list(path),
            threads=set(threads),
        )
        edge.add_occurrence(entry, path, threads)
        detail = (
            f"{dest.instance} re-enters its own guarded mutex while it is already "
            f"held (lock stack: {' -> '.join(held)}). Os::Mutex is not recursive, "
            f"so this hangs whenever the chain is taken."
        )
        for existing in self.findings:
            if (
                existing.kind == FindingKind.SELF_DEADLOCK
                and existing.cycle == [dest.instance]
            ):
                existing.edges[0].threads |= threads
                existing.edges[0].add_occurrence(entry, path, threads)
                return
        self.findings.append(
            Finding(
                kind=FindingKind.SELF_DEADLOCK,
                severity=Severity.ERROR,
                cycle=[dest.instance],
                edges=[edge],
                detail=detail,
            )
        )

    def _detect_atomic_reentrant(self) -> None:
        """Flag a single full-expression that double-locks one mutex-backed atomic.

        This is a self-deadlock with no cycle and no second thread: the second
        locked handle re-locks a non-recursive Os::Mutex the first still holds.
        Reported for a handler a real thread reaches, so dead code is not flagged.
        """
        for name in sorted(self.instances):
            info = self.instances[name]
            reentrant: Dict[str, Set[str]] = {}
            for _entry, flow_entry, threads in self._reachable_flow_entries(name, info):
                real = {t for t in threads if t.startswith(THREAD_ORIGIN_PREFIX)}
                if not real:
                    continue
                for member in self.graph.flow.facet(
                    info.component_name, flow_entry, "atomic_reentrant"
                ):
                    atomic = self._lock_id(LockKind.ATOMIC, name, member)
                    if (atomic, atomic) in self.suppressions:
                        continue
                    reentrant.setdefault(atomic, set())
                    reentrant[atomic] |= real
            for atomic, real in sorted(reentrant.items()):
                labels = ", ".join(sorted(self._thread_label(t) for t in real))
                self.findings.append(
                    Finding(
                        kind=FindingKind.ATOMIC_REENTRANT,
                        severity=Severity.ERROR,
                        cycle=[atomic],
                        edges=[
                            LockEdge(
                                holder=atomic,
                                acquired=atomic,
                                entry=PortKey(name, ""),
                                witness=[],
                                threads=set(real),
                            )
                        ],
                        detail=(
                            f"{atomic} is locked twice in one full-expression (two "
                            f"handles on the same mutex-backed Utils::Atomic, or a "
                            f"re-entry while a handle is held). Os::Mutex is not "
                            f"recursive, so the second acquisition self-deadlocks "
                            f"whenever the statement runs (threads: {labels})."
                        ),
                    )
                )

    # ------------------------------------------------------------------
    # Cycle detection
    # ------------------------------------------------------------------

    def _strongly_connected_components(self) -> List[List[str]]:
        """Tarjan's SCC over the lock-order graph (iterative)"""
        graph: Dict[str, List[str]] = {}
        for holder, acquired in self.lock_edges:
            graph.setdefault(holder, []).append(acquired)
            graph.setdefault(acquired, [])

        index_counter = [0]
        index: Dict[str, int] = {}
        lowlink: Dict[str, int] = {}
        stack: List[str] = []
        on_stack: Set[str] = set()
        result: List[List[str]] = []

        for root in sorted(graph):
            if root in index:
                continue
            work: List[Tuple[str, int]] = [(root, 0)]
            while work:
                node, child_idx = work[-1]
                if child_idx == 0:
                    index[node] = lowlink[node] = index_counter[0]
                    index_counter[0] += 1
                    stack.append(node)
                    on_stack.add(node)

                recursed = False
                children = graph[node]
                for i in range(child_idx, len(children)):
                    child = children[i]
                    if child not in index:
                        work[-1] = (node, i + 1)
                        work.append((child, 0))
                        recursed = True
                        break
                    if child in on_stack:
                        lowlink[node] = min(lowlink[node], index[child])
                if recursed:
                    continue

                if lowlink[node] == index[node]:
                    component = []
                    while True:
                        member = stack.pop()
                        on_stack.discard(member)
                        component.append(member)
                        if member == node:
                            break
                    result.append(component)

                work.pop()
                if work:
                    parent = work[-1][0]
                    lowlink[parent] = min(lowlink[parent], lowlink[node])

        return result

    def _elementary_cycles(self, component: List[str]) -> List[List[str]]:
        """Enumerate elementary cycles inside one SCC, shortest first"""
        members = set(component)
        adjacency: Dict[str, List[str]] = {
            node: sorted(
                acquired
                for (holder, acquired) in self.lock_edges
                if holder == node and acquired in members and acquired != node
            )
            for node in sorted(members)
        }

        cycles: List[List[str]] = []

        def dfs(node: str, start: str, path: List[str], on_path: Set[str]) -> None:
            if len(cycles) >= self.max_cycles:
                return
            for nxt in adjacency.get(node, []):
                if nxt == start:
                    cycles.append(list(path))
                    if len(cycles) >= self.max_cycles:
                        return
                    continue
                if nxt in on_path or nxt < start:
                    continue
                path.append(nxt)
                on_path.add(nxt)
                dfs(nxt, start, path, on_path)
                on_path.discard(nxt)
                path.pop()

        for start in sorted(members):
            # Only enumerate cycles whose smallest member is the start node,
            # so each elementary cycle is emitted exactly once.
            dfs(start, start, [start], {start})
            if len(cycles) >= self.max_cycles:
                self.truncated = True
                break

        cycles.sort(key=lambda c: (len(c), c))
        return cycles

    def _classify_cycle(self, cycle: List[str]) -> Tuple[FindingKind, Severity, str]:
        """Decide whether a lock-order cycle can actually interleave.

        A live deadlock needs two *distinct real threads* taking the locks in
        opposite orders - one edge driven by thread A, another by thread B != A.
        Only a ``<thread:...>`` origin counts as a real thread; ``<unknown>`` is
        not proof of a concurrent thread, so a cycle whose only "second thread"
        is ``<unknown>`` is latent (warning), not live (error).
        """
        edges = self._cycle_edges(cycle)
        real_sets = [
            {t for t in edge.threads if t.startswith(THREAD_ORIGIN_PREFIX)}
            for edge in edges
        ]
        distinct_possible = any(
            t1 != t2
            for i in range(len(real_sets))
            for j in range(i + 1, len(real_sets))
            for t1 in real_sets[i]
            for t2 in real_sets[j]
        )
        order = " -> ".join([*cycle, cycle[0]])
        kinds = self._cycle_lock_kinds(cycle)
        # A cycle that is purely guarded-port mutexes is the classic ABBA; one
        # that spans an explicit mutex, m_paramLock or a Utils::Atomic handle is
        # the generalized lock-order variant, carrying its own code.
        spans_extra = kinds - {LockKind.GUARDED}
        kinds_phrase = ", ".join(sorted(str(k) for k in kinds))

        if distinct_possible:
            # Every lock kind is now held over a precisely recovered span - the
            # guarded-port mutex across the guarded handler body, an explicit
            # Os::Mutex / Utils::Atomic handle over its lexical extent, the param
            # lock only as a leaf - so a cycle two distinct threads can drive in
            # opposite orders is a proven deadlock (ERROR), not an approximation.
            return (
                (FindingKind.LOCK_ORDER_ABBA if spans_extra else FindingKind.ABBA),
                Severity.ERROR,
                f"Lock order cycle {order} (locks: {kinds_phrase}). Different "
                f"threads can take these locks in opposite orders, so the chains "
                f"can deadlock against each other.",
            )

        real = sorted(set().union(*real_sets)) if real_sets else []
        reach = ", ".join(real) if real else "no attributed thread"
        return (
            FindingKind.ABBA_SINGLE_THREAD,
            Severity.WARNING,
            f"Lock order cycle {order}, but no two distinct threads are known to "
            f"drive it in opposite orders (real threads: {reach}). It cannot "
            f"interleave today; it becomes a deadlock as soon as a second thread "
            f"reaches either side.",
        )

    def _cycle_edges(self, cycle: List[str]) -> List[LockEdge]:
        edges = []
        for i, node in enumerate(cycle):
            nxt = cycle[(i + 1) % len(cycle)]
            edge = self.lock_edges.get((node, nxt))
            if edge is not None:
                edges.append(edge)
        return edges

    def _cycle_lock_kinds(self, cycle: List[str]) -> Set[LockKind]:
        """The set of lock kinds the nodes of a cycle span."""
        return {self.lock_kinds.get(node, LockKind.GUARDED) for node in cycle}

    def detect_cycles(self) -> None:
        """Turn lock-order cycles into findings"""
        for component in self._strongly_connected_components():
            if len(component) < 2:
                continue
            for cycle in self._elementary_cycles(component):
                kind, severity, detail = self._classify_cycle(cycle)
                # Latent single-thread cycles are not a current hazard - they
                # need a second real thread wired in to deadlock - so they are
                # not reported.
                if kind == FindingKind.ABBA_SINGLE_THREAD:
                    continue
                self.findings.append(
                    Finding(
                        kind=kind,
                        severity=severity,
                        cycle=cycle,
                        edges=self._cycle_edges(cycle),
                        detail=detail,
                    )
                )

    # ------------------------------------------------------------------
    # Reporting
    # ------------------------------------------------------------------

    @staticmethod
    def _thread_label(origin: str) -> str:
        """A thread origin as shown in the report, without the <thread:...> wrap."""
        if origin.startswith(THREAD_ORIGIN_PREFIX):
            return origin[len(THREAD_ORIGIN_PREFIX) : -1]
        return origin

    def _call_chains_for(self, entry: PortKey) -> Dict[str, List[str]]:
        """Per real thread, the call chain from its origin down to ``entry``."""
        chains: Dict[str, List[str]] = {}
        for thread in sorted(self.graph.threads_reaching(entry)):
            if not thread.startswith(THREAD_ORIGIN_PREFIX):
                continue
            path = self.graph.origin_call_path(thread, entry)
            if path:
                chains[thread] = path
        return chains

    def _witnesses_to_show(self, finding: "Finding") -> List[EdgeWitness]:
        """The witness to display for each of a finding's edges.

        For an ABBA, pick a pair of entries - one per edge - driven by two
        distinct real threads, so the evidence shows the cross-thread
        interleaving rather than a coincidental shared thread (the shortest
        witness of two edges can be the same thread). Otherwise, and for every
        other edge, use that edge's shortest witness.
        """
        def shortest(edge: LockEdge) -> EdgeWitness:
            if edge.occurrences:
                return min(edge.occurrences.values(), key=lambda o: len(o.witness))
            return EdgeWitness(edge.entry, list(edge.witness), set(edge.threads))

        chosen = [shortest(edge) for edge in finding.edges]
        if (
            finding.kind not in (FindingKind.ABBA, FindingKind.LOCK_ORDER_ABBA)
            or len(finding.edges) < 2
        ):
            return chosen

        def real(threads: Set[str]) -> Set[str]:
            return {t for t in threads if t.startswith(THREAD_ORIGIN_PREFIX)}

        best: Optional[Tuple[int, int, int, EdgeWitness, EdgeWitness]] = None
        for i, edge_i in enumerate(finding.edges):
            for j, edge_j in enumerate(finding.edges):
                if i == j:
                    continue
                for occ_i in edge_i.occurrences.values():
                    reach_i = real(occ_i.threads)
                    for occ_j in edge_j.occurrences.values():
                        reach_j = real(occ_j.threads)
                        if any(a != b for a in reach_i for b in reach_j):
                            total = len(occ_i.witness) + len(occ_j.witness)
                            if best is None or total < best[0]:
                                best = (total, i, j, occ_i, occ_j)
        if best is not None:
            _, i, j, occ_i, occ_j = best
            chosen[i] = occ_i
            chosen[j] = occ_j
        return chosen

    def format_report(self) -> str:
        lines: List[str] = []
        lines.append("=" * 72)
        lines.append("Guarded Port Deadlock Analysis")
        lines.append("=" * 72)
        lines.append("")
        guarded = {
            name: info.guarded_entries()
            for name, info in self.instances.items()
            if info.guarded_entries()
        }
        flow = self.graph.flow
        flow_lookups = flow.stats_precise + flow.stats_conservative
        if flow_lookups:
            flow_label = "C++ handlers resolved"
            flow_summary = f"{flow.stats_precise}/{flow_lookups}"
            if flow.stats_conservative:
                flow_summary += f" ({flow.stats_conservative} conservative)"
        else:
            flow_label = "C++ handler flow"
            flow_summary = "not required" if not flow.is_empty else "not available"
        kind_counts = Counter(self.lock_kinds.values())
        nodes_summary = str(len(self.lock_kinds))
        spanned = [k for k in LockKind if kind_counts.get(k)]
        if spanned:
            nodes_summary += " (" + ", ".join(
                f"{kind_counts[k]} {k}" for k in spanned
            ) + ")"
        summary_rows = (
            ("Component instances", str(len(self.instances))),
            ("Instances with guarded ports", str(len(guarded))),
            ("Lock-order nodes", nodes_summary),
            ("Lock-order edges", str(len(self.lock_edges))),
            (flow_label, flow_summary),
            ("Findings", str(len(self.findings))),
        )
        label_width = max(len(label) for label, _ in summary_rows) + 1
        lines.extend(
            f"{label + ':':<{label_width}}  {value}" for label, value in summary_rows
        )
        if self.truncated:
            lines.append(
                "NOTE: traversal hit a configured bound; results may be partial."
            )
        lines.append("")

        if not self.findings:
            lines.append("No guarded-port lock-order hazards found.")
            lines.append("")
            return "\n".join(lines)

        ordered = sorted(
            self.findings, key=lambda f: (-f.severity.rank, f.kind.value, f.cycle)
        )
        lines.extend(rules.legend(KIND_CODE.get(f.kind, "") for f in ordered))
        lines.append("")
        for finding in ordered:
            order = " -> ".join([*finding.cycle, finding.cycle[0]])
            lines.append("-" * 72)
            lines.append(
                rules.headline(
                    finding.severity.value.upper(),
                    KIND_CODE.get(finding.kind, ""),
                    order,
                )
            )
            lines.append("-" * 72)
            kinds = self._cycle_lock_kinds(finding.cycle)
            lines.append(f"  locks: {', '.join(sorted(str(k) for k in kinds))}")
            witnesses = self._witnesses_to_show(finding)
            for edge, shown in zip(finding.edges, witnesses, strict=True):
                lines.append(f"  hold {edge.holder}, lock {edge.acquired}")
                lines.append(f"    entry: {shown.entry}")
                # Show every thread that reaches this edge (the union across all
                # its entries); only real <thread:...> ones interleave, and
                # <unknown> is latent, so summarize any non-thread token.
                real = sorted(
                    t for t in edge.threads if t.startswith(THREAD_ORIGIN_PREFIX)
                )
                labels = [self._thread_label(t) for t in real]
                threads_label = ", ".join(labels) if labels else "none attributed"
                if UNKNOWN_THREAD in edge.threads:
                    threads_label += "  (+unknown)"
                lines.append(f"    threads: {threads_label}")
                if self.show_call_chains:
                    for thread, path in self._call_chains_for(shown.entry).items():
                        lines.append(f"    reached by {self._thread_label(thread)}:")
                        lines.extend(f"        {hop}" for hop in path)
                lines.extend(f"      {hop}" for hop in shown.witness)
                lines.append("")
        return "\n".join(lines)

    def to_json(self) -> str:
        payload = {
            "topology": str(self.graph.topology_path),
            "truncated": self.truncated,
            "instances": {
                name: {
                    "kind": str(info.kind),
                    "guarded_entries": info.guarded_entries(),
                }
                for name, info in sorted(self.instances.items())
            },
            "lock_nodes": {
                node: str(kind) for node, kind in sorted(self.lock_kinds.items())
            },
            "lock_edges": [
                {
                    "holder": edge.holder,
                    "holder_kind": str(self.lock_kinds.get(edge.holder, LockKind.GUARDED)),
                    "acquired": edge.acquired,
                    "acquired_kind": str(
                        self.lock_kinds.get(edge.acquired, LockKind.GUARDED)
                    ),
                    "entry": str(edge.entry),
                    "threads": sorted(edge.threads),
                    "witness": edge.witness,
                }
                for edge in sorted(
                    self.lock_edges.values(), key=lambda e: (e.holder, e.acquired)
                )
            ],
            "findings": [
                {
                    "kind": str(finding.kind),
                    "code": KIND_CODE.get(finding.kind, ""),
                    "severity": str(finding.severity),
                    "cycle": finding.cycle,
                    "lock_kinds": sorted(
                        str(k) for k in self._cycle_lock_kinds(finding.cycle)
                    ),
                    "detail": finding.detail,
                    "edges": [
                        {
                            "holder": edge.holder,
                            "acquired": edge.acquired,
                            "entry": str(shown.entry),
                            "threads": sorted(edge.threads),
                            "witness": shown.witness,
                            **(
                                {"call_chains": self._call_chains_for(shown.entry)}
                                if self.show_call_chains
                                else {}
                            ),
                        }
                        for edge, shown in zip(
                            finding.edges,
                            self._witnesses_to_show(finding),
                            strict=True,
                        )
                    ],
                }
                for finding in self.findings
            ],
        }
        return json.dumps(payload, indent=2)

    def to_dot(self) -> str:
        in_cycle = {
            edge.key for finding in self.findings for edge in finding.edges
        }
        lines = ["digraph guarded_lock_order {", '  rankdir="LR";', "  node [shape=box];"]
        lines.extend(
            f'  "{name}";'
            for name in sorted(
                {e.holder for e in self.lock_edges.values()}
                | {e.acquired for e in self.lock_edges.values()}
            )
        )
        for edge in sorted(
            self.lock_edges.values(), key=lambda e: (e.holder, e.acquired)
        ):
            attrs = 'color="red", penwidth=2' if edge.key in in_cycle else ""
            suffix = f' [{attrs}]' if attrs else ""
            lines.append(f'  "{edge.holder}" -> "{edge.acquired}"{suffix};')
        lines.append("}")
        return "\n".join(lines)

    # ------------------------------------------------------------------
    # Entry point
    # ------------------------------------------------------------------

    def run(self) -> List[Finding]:
        """Run the full analysis and return the findings"""
        logger.info(
            f"Found {len(self.instances)} component instances, "
            f"{self.graph.connection_count} connections"
        )

        self.build_lock_graph()
        self.detect_cycles()
        self._detect_atomic_reentrant()
        logger.info(
            f"Lock-order graph: {len(self.lock_kinds)} nodes, "
            f"{len(self.lock_edges)} edges, {len(self.findings)} findings"
        )
        return self.findings


def load_suppressions(path: Path) -> Set[Tuple[str, str]]:
    """Read a suppression file of ``holder -> acquired`` lock-order pairs.

    A bare instance name suppresses that instance's self-deadlock edge. Use
    this to record a lock ordering that is enforced by construction outside the
    topology; each entry hides a real edge, so keep them commented.
    """
    suppressions: Set[Tuple[str, str]] = set()
    for raw in path.read_text().splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if "->" in line:
            holder, acquired = (part.strip() for part in line.split("->", 1))
            if holder and acquired:
                suppressions.add((holder, acquired))
        else:
            suppressions.add((line, line))
    return suppressions


def add_cli_arguments(parser: argparse.ArgumentParser) -> None:
    """Register this analyzer's options on a parser (shared by the standalone
    CLI and the ``fprime-lint guarded-port`` subcommand)."""
    cli.add_topology_args(parser)
    cli.add_report_args(parser)
    parser.add_argument(
        "--suppress",
        type=Path,
        help="File of 'holder -> acquired' lock orderings to ignore",
    )
    parser.add_argument(
        "--call-chains",
        action="store_true",
        help="Show, per finding edge, the full call chain from each driving "
        "thread's origin down to the guarded entry",
    )
    for flag, default, what in (
        ("--max-lock-depth", DEFAULT_MAX_LOCK_DEPTH, "nested guarded locks to explore"),
        ("--max-states", DEFAULT_MAX_STATES, "traversal states"),
        ("--max-cycles", DEFAULT_MAX_CYCLES, "cycles to report per lock group"),
    ):
        parser.add_argument(
            flag, type=int, default=default, help=f"Maximum {what} (default {default})"
        )


def run(args) -> int:
    """Run the guarded-port deadlock analysis from already-parsed arguments."""
    suppressions = set()
    if args.suppress:
        if not args.suppress.exists():
            logger.error(f"Suppression file not found: {args.suppress}")
            return 1
        suppressions = load_suppressions(args.suppress)
        logger.info(f"Loaded {len(suppressions)} suppressions from {args.suppress}")

    try:
        graph = cli.load_graph(args, cli.load_flow(args))
    except cli.CliError as e:
        return cli.report_error(e, args.verbose)

    analyzer = GuardedPortAnalyzer(
        graph=graph,
        max_lock_depth=args.max_lock_depth,
        max_states=args.max_states,
        max_cycles=args.max_cycles,
        suppressions=suppressions,
        show_call_chains=args.call_chains,
    )

    try:
        findings = analyzer.run()
    except UnresolvedFlowError as e:
        return cli.report_unresolved(e)

    cli.write_or_print(analyzer.format_report(), args.output)
    if args.json:
        cli.write_or_print(analyzer.to_json(), args.json)
    if args.fail_on == "never":
        return 0

    threshold = Severity(args.fail_on).rank
    failing = [f for f in findings if f.severity.rank >= threshold]
    if failing:
        logger.error(
            f"{len(failing)} finding(s) at or above severity '{args.fail_on}'"
        )
    return len(failing)


def main():
    parser = argparse.ArgumentParser(
        description=(
            "Analyze an F' topology for guarded-port lock-order hazards "
            "(ABBA deadlocks) using fprime_python_model"
        ),
        epilog="Requires FPRIME_ENABLE_JSON_MODEL_GENERATION in CMakeLists.txt",
    )
    add_cli_arguments(parser)
    args = cli.parse_args(parser)
    cli.configure_logging(args.verbose)
    return run(args)


if __name__ == "__main__":
    sys.exit(main())
