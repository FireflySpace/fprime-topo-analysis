#!/usr/bin/env python3
"""
Port Flow Map - shared intra-component call flow for topology analyses

The FPP topology (via ``fpp-to-json``) describes *inter*-component flow: which
output port is wired to which input port, and how each input port is dispatched.
It says nothing about *intra*-component flow - which output ports a given input
handler actually invokes - because that lives in the C++ implementation.

``component_call_graph.py`` recovers that half with libclang and writes it out as
a flow map. This module loads that flow map and answers the one question the
topology analyses need:

    Given component C and the handler entered at input port P, which of C's
    output ports can be invoked before that handler returns?

Both the guarded-port deadlock analysis and the queue priority analysis are
driven by that question, so they share this engine and stay consistent with each
other.

Resolution is strict by default. If the flow map is missing, does not cover a
component, does not cover a handler, or marks a handler ``opaque`` because
libclang could not resolve one of its calls, the lookup raises
``UnresolvedFlowError`` rather than guessing.

The alternative - assuming an unresolved handler may call every output port - is
sound in the formal sense but useless in practice: on a real deployment it makes
almost every guarded component appear to reach almost every other, burying real
defects under false positives. Failing loudly says "the C++ analysis did not
run, so this result would be meaningless" instead of printing a meaningless
result. Callers that genuinely want the over-approximation must opt in
explicitly via ``PortFlowMap.permissive()``.
"""

import json
import logging
from pathlib import Path
from typing import Dict, List, Optional

logger = logging.getLogger(__name__)

# v2 adds per-component `tasks` (Os::Task threads a component spawns itself).
# v3 adds per-handler `input_asserts` (FW_ASSERT sites tainted by a handler arg).
# v4 adds per-handler `tlm_writes`/`events_emitted` (declared-but-dead detection).
# v5 reworks `input_asserts` to clang decl/type taint, with a resolved `source`.
# v6 adds per-handler `looped_ports` (output arrays driven in a loop vs a single
# computed index - sizes queue fan-out through a run-time-routed port array).
# v7 adds per-handler lock-context facts for the deadlock analysis: `reads_param`
# (calls paramGet_<NAME>, so it takes m_paramLock), `atomic_scoped_ports` (output
# ports invoked while a Utils::Atomic handle holds that atomic's mutex, keyed by
# member) and `atomic_reentrant` (atomics double-locked in one full-expression).
# v8 adds `allocations`: per-handler the heap-allocation sites reachable in its
# call closure, a whole-component `allocations` aggregate, and per-task
# `allocations` - the dynamic-allocation FSW audit.
# v9 replaces the atomic-only lock facts with one held-lock model: `scoped_ports`
# (lock id -> ports held across it, for every lock kind - the deadlock lock-order
# edges), `held_locks` (the lock ids a handler holds while touching state - the
# data-race coordination set) and `nested_locks`. m_paramLock is leaf-only (never
# held across parameterUpdated).
# v10 adds a top-level `priority_inheritance` bool (whether the linked Os mutex
# sets PTHREAD_PRIO_INHERIT - bounds priority-inversion / rate-group waits) and a
# per-handler `blocking_calls` facet (blocking/expensive calls in the closure -
# file I/O, blocking third-party calls - a rate-group critical-section cost signal);
# destructors are now walked, so their allocation sites are captured too.
# v11 attributes tlmWrite_/log_ emits to the DECLARING component (the helper's
# semantic_parent) so the whole-component tlm_writes/events_emitted aggregate
# credits an emit made through a delegate back-pointer to the right component.
FLOW_FORMAT_VERSION = 11


# F' implementation classes do not have to match the FPP component name. The
# common conventions append one of these suffixes, e.g. FPP Svc.TlmChan
# is implemented by C++ Svc::TlmChanImpl.
IMPL_CLASS_SUFFIXES = ("", "Impl", "ComponentImpl", "ComponentImp")


class UnresolvedFlowError(RuntimeError):
    """A handler's output ports could not be resolved from the C++.

    Carries the specific handler so the caller can report exactly which
    function needs attention, rather than failing with a generic message.
    """

    def __init__(self, component: str, entry: str, reason: str):
        self.component = component
        self.entry = entry
        self.reason = reason
        super().__init__(f"{component}.{entry}: {reason}")


class PortFlowMap:
    """Resolves component handlers to the output ports they can invoke"""

    def __init__(self, data: Optional[dict] = None, strict: bool = True):
        self.data = data or {}
        # C++-style component name -> handler entry -> record
        self.components: Dict[str, dict] = self.data.get("components", {})
        # Whether the linked Os mutex implementation inherits priority
        # (PTHREAD_PRIO_INHERIT). True/False when the build's Os mutex source was
        # found and scanned, None when undetermined (no flow map, or the Os layer
        # was not in the compilation). The priority-inversion and rate-group
        # checks read this to bound an otherwise-unbounded wait.
        self.priority_inheritance: Optional[bool] = self.data.get(
            "priority_inheritance"
        )
        self.strict = strict
        self.stats_precise = 0
        self.stats_conservative = 0
        # Handlers that could not be resolved, collected for reporting
        self.unresolved: Dict[str, str] = {}

    @classmethod
    def permissive(cls, data: Optional[dict] = None) -> "PortFlowMap":
        """A flow map that assumes an unresolved handler calls every output.

        This opt-in mode is useful for exercising topology-level dispatch rules
        in isolation and for a deliberate worst-case sweep. It is not appropriate
        for reporting real findings, because unresolved handlers manufacture
        chains that the C++ may never take.
        """
        return cls(data, strict=False)

    @classmethod
    def load(cls, path: Path, strict: bool = True) -> "PortFlowMap":
        """Load a flow map produced by component_call_graph.py

        Raises:
            FileNotFoundError: If the flow map does not exist
            ValueError: If the flow map is malformed or an unsupported version
        """
        if not path.exists():
            raise FileNotFoundError(f"Flow map not found: {path}")
        try:
            data = json.loads(path.read_text())
        except json.JSONDecodeError as e:
            raise ValueError(f"Malformed flow map {path}: {e}") from e

        version = data.get("version")
        if version != FLOW_FORMAT_VERSION:
            raise ValueError(
                f"Unsupported flow map version {version!r} in {path}; "
                f"expected {FLOW_FORMAT_VERSION}"
            )
        return cls(data, strict=strict)

    @classmethod
    def empty(cls) -> "PortFlowMap":
        """An empty strict flow map; every lookup fails until one is loaded"""
        return cls()

    @property
    def is_empty(self) -> bool:
        return not self.components

    @staticmethod
    def _cpp_name(component_qualified_name: str) -> str:
        """Convert an FPP qualified name to the C++ spelling"""
        return component_qualified_name.replace(".", "::")

    def _candidate_names(self, component: str) -> List[str]:
        """C++ class names an FPP component might be implemented as"""
        base = self._cpp_name(component)
        return [f"{base}{suffix}" for suffix in IMPL_CLASS_SUFFIXES]

    def _component_record(self, component: str) -> Optional[dict]:
        """Find the flow map record for a component, trying impl naming"""
        for name in self._candidate_names(component):
            record = self.components.get(name)
            if record is not None:
                return record
        return None

    def _lookup(self, component: str, entry: str) -> Optional[dict]:
        """Find the record for one handler, if the flow map has it"""
        record = self._component_record(component)
        if record is None:
            return None
        return record.get("handlers", {}).get(entry)

    def has_component(self, component: str) -> bool:
        """Whether the flow map covers this component at all"""
        return self._component_record(component) is not None

    def tasks_for(self, component: str) -> List[dict]:
        """Threads a component spawns itself via Os::Task, each as
        ``{"name": routine, "ports": [...]}`` naming the output ports that task
        drives. Empty when the C++ was not analyzed or none were found."""
        record = self._component_record(component)
        return record.get("tasks", []) if record else []

    def handler_entries(self, component: str) -> List[str]:
        """Every handler entry key the flow map records for a component: input-port
        names, ``cmd:<MNEMONIC>`` commands, internal-interface handlers and the
        parameter hooks (``param:updated`` / ``param:loaded``).

        These are exactly the runtime entry points - the closures the extractor
        resolved from real call sites - as opposed to constructors and
        init*/configure* setup, which are not handler entries. The dynamic-
        allocation check uses this to decide which allocation sites lie on a
        runtime path. Empty when the C++ was not analyzed."""
        record = self._component_record(component)
        return sorted((record or {}).get("handlers", {}).keys())

    def outputs_for(
        self,
        component: str,
        entry: str,
        all_outputs: List[str],
    ) -> List[str]:
        """Output ports reachable from one handler.

        Falls back to ``all_outputs`` whenever the answer is not known to be
        complete: no flow map, component absent, handler absent, or the handler
        was marked opaque because libclang could not resolve one of its calls.

        :param component: FPP qualified component name, e.g. ``Svc.BufferManager``
        :param entry: input port name, or ``cmd:<MNEMONIC>`` for a command
        :param all_outputs: every output port the component declares
        """
        record = self._lookup(component, entry)
        if record is None or record.get("opaque", True):
            reason = self._unresolved_reason(component, record)
            self.unresolved[f"{component}.{entry}"] = reason
            if self.strict:
                raise UnresolvedFlowError(component, entry, reason)
            self.stats_conservative += 1
            return list(all_outputs)

        declared = set(all_outputs)
        # Intersect with the declared ports so a stale flow map cannot invent
        # ports that the topology does not have.
        resolved = [port for port in record.get("ports", []) if port in declared]
        self.stats_precise += 1
        return resolved

    def _unresolved_reason(self, component: str, record: Optional[dict]) -> str:
        """Explain precisely why a handler could not be resolved"""
        if self.is_empty:
            return "no flow map was supplied; run component_call_graph.py first"
        if not self.has_component(component):
            return (
                "component absent from the flow map; its source may not be in "
                "compile_commands.json"
            )
        if record is None:
            return "handler absent from the flow map; it may not be implemented in C++"
        return (
            "handler marked opaque: libclang could not resolve a call it makes "
            "(function pointer, delegate, or a parse error in that translation unit)"
        )

    def is_precise(self, component: str, entry: str) -> bool:
        """Whether this handler resolved to an exact output port set"""
        record = self._lookup(component, entry)
        return record is not None and not record.get("opaque", True)

    def facet(self, component: str, entry: str, name: str) -> List[str]:
        """One extra recorded fact about a handler.

        Facets are the C++ details beyond port usage: ``guarded_ports`` (ports
        the handler tests with isConnected before invoking), ``fields`` (non-port
        members it touches) and ``event_severities``. An absent facet is an
        empty list rather than an error, so a check that wants one degrades to
        finding nothing rather than failing the whole run.
        """
        record = self._lookup(component, entry)
        if record is None:
            return []
        return list(record.get(name, []))

    def component_facet(self, component: str, name: str) -> List[str]:
        """A whole-component recorded fact, aggregated across every method of the
        component (not one handler): ``tlm_writes`` and ``events_emitted``.

        Telemetry and events are often emitted from lifecycle hooks that are not
        port handlers, so "is this channel written anywhere in the component" is
        a component-level question, not a per-handler one. An absent facet is an
        empty list, so the caller degrades to finding nothing rather than failing.
        """
        record = self._component_record(component)
        if record is None:
            return []
        return list(record.get(name, []))

    def handler_pumps_queue(self, component: str, entry: str) -> bool:
        """Whether this handler drains the message queue (doDispatch /
        dispatchCurrentMessages) - i.e. it is a queued component's pump."""
        record = self._lookup(component, entry)
        return bool(record and record.get("pumps_queue", False))

    def handler_reads_param(self, component: str, entry: str) -> bool:
        """Whether this handler calls paramGet_<NAME>, which takes m_paramLock.

        The deadlock analysis treats it as a brief (leaf) acquisition of the
        parameter lock while the handler's other locks are held - the reverse of
        the parameterUpdated hook, which holds m_paramLock across its own calls.
        """
        record = self._lookup(component, entry)
        return bool(record and record.get("reads_param", False))

    def scoped_ports(self, component: str, entry: str) -> Dict[str, List[str]]:
        """Output ports invoked while a lock is held, keyed by lock id.

        The lock id is ``<guarded>`` (a this->lock() span), ``mutex:<Owner::m>``
        (an Os::ScopeLock / m.lock() span) or ``atomic:<Owner::m>`` (a
        Utils::Atomic handle scope). Each listed port is invoked with that lock
        held, so it is a lock-order edge from the lock. Empty when the handler
        holds no lock across a call."""
        record = self._lookup(component, entry)
        if record is None:
            return {}
        scoped = record.get("scoped_ports", {})
        return {lock_id: list(ports) for lock_id, ports in scoped.items()}

    def held_locks(self, component: str, entry: str) -> List[str]:
        """The lock ids this handler's closure holds while touching component state.

        A this->lock() span resolves to ``<guarded>``, an Os::ScopeLock / m.lock()
        to ``mutex:<Owner::m>``, a Utils::Atomic handle to ``atomic:<Owner::m>``.
        Consumed by the data-race check: two handlers are synchronized on a member
        iff a common held lock covers both. The guarded input-port mutex a guarded
        handler holds over its whole body is a topology fact (the port kind), so
        the check adds it; this carries the explicit locks the C++ makes visible."""
        record = self._lookup(component, entry)
        if record is None:
            return []
        return list(record.get("held_locks", []))

    def nested_locks(self, component: str, entry: str) -> List[List[str]]:
        """``[holder, acquired]`` lock-id pairs a handler takes nested (the
        acquired lock's acquisition point lies within the holder's span)."""
        record = self._lookup(component, entry)
        if record is None:
            return []
        return [list(pair) for pair in record.get("nested_locks", [])]

    def summary(self) -> str:
        """One-line description of how much precision was available"""
        if self.is_empty:
            return (
                "No flow map supplied"
                if self.strict
                else "No flow map: assuming every handler may invoke every "
                "output port (permissive mode)"
            )
        total = self.stats_precise + self.stats_conservative
        if total == 0:
            return f"Flow map loaded: {len(self.components)} component(s)"
        pct = 100.0 * self.stats_precise / total
        if self.strict:
            return (
                f"Flow map: {self.stats_precise}/{total} handler lookups "
                f"resolved precisely from the C++ (strict mode)"
            )
        return (
            f"Flow map: {self.stats_precise}/{total} handler lookups resolved "
            f"precisely ({pct:.0f}%), {self.stats_conservative} fell back to "
            f"all-outputs (permissive mode)"
        )
