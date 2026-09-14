"""
Deadlock detection across the four lock contexts, not only guarded ports.

The lock-order graph's nodes are every lock a synchronous chain can hold - the
guarded-port mutex, an explicit Os::Mutex member, the parameter lock, and a
mutex-backed Utils::Atomic handle - so a cycle through any mix of them is a
deadlock. Each fixture exercises one context end to end (FPP topology + the C++
that makes it precise), mirroring the hybrid analysis of test_flow_precision.
"""

from fprime_topology_analysis import rules
from fprime_topology_analysis.guarded_port_analyzer import (
    FindingKind,
    GuardedPortAnalyzer,
    LockKind,
    Severity,
)
from fprime_topology_analysis.port_flow import PortFlowMap


def analyze(graph_builder, topology, flow_map_builder, *sources):
    """Run the analyzer over a topology made precise by its C++ flow map.

    Permissive mode: the fixtures' active drivers have no C++, so they fall back
    to all-outputs (which is exactly their one output port), while the
    lock-bearing components resolve precisely and carry their lock facts.
    """
    flow = PortFlowMap.permissive(flow_map_builder(*sources))
    analyzer = GuardedPortAnalyzer(graph_builder(topology, flow))
    analyzer.run()
    return analyzer


def finding_of(analyzer, kind):
    return next((f for f in analyzer.findings if f.kind == kind), None)


# ----------------------------------------------------------------------
# (a) Explicit Os::Mutex + a guarded port
# ----------------------------------------------------------------------


def test_explicit_mutex_and_guarded_port_abba(graph_builder, flow_map_builder):
    """A held Os::Mutex on one side and a guarded mutex on the other close an ABBA"""
    analyzer = analyze(graph_builder, "mutex_abba", flow_map_builder, "MutexAbba.cpp")

    guarded = "RegTest.a"
    mutex = "RegTest.b mutex:m_lock"
    # Both orders are present: guarded-then-mutex and mutex-then-guarded.
    assert (guarded, mutex) in analyzer.lock_edges
    assert (mutex, guarded) in analyzer.lock_edges
    assert analyzer.lock_kinds[guarded] == LockKind.GUARDED
    assert analyzer.lock_kinds[mutex] == LockKind.MUTEX

    finding = finding_of(analyzer, FindingKind.LOCK_ORDER_ABBA)
    assert finding is not None
    # The held-lock model recovers the mutex's real span: m_lock is held across
    # toA (b.tIn locks it, calls out, then unlocks), so the mutex->guarded edge is
    # proven, not approximated - a live cross-thread ABBA is an ERROR.
    assert finding.severity == Severity.ERROR
    assert set(finding.cycle) == {guarded, mutex}
    # Two distinct real threads drive the opposite orders.
    threads = set().union(*(e.threads for e in finding.edges))
    assert len({t for t in threads if t.startswith("<thread:")}) >= 2
    # The generalized variant carries its own code, not the guarded-only one.
    from fprime_topology_analysis.guarded_port_analyzer import KIND_CODE

    assert KIND_CODE[finding.kind] == rules.FTA_LOCK_ORDER_ABBA


# ----------------------------------------------------------------------
# (b) The parameter lock vs a guarded port, in both orders
# ----------------------------------------------------------------------


def test_param_lock_is_leaf_only_no_param_cycle(graph_builder, flow_map_builder):
    """m_paramLock is a LEAF, never held across an out-call, so it closes no cycle.

    F' releases m_paramLock before calling parameterUpdated (paramSet_X does
    lock; store; unLock; parameterUpdated(id)), so the hook - even when it calls a
    guarded port wired back into the component - holds no param lock. The only
    param edge is the leaf guarded->param (schedIn holds the guarded mutex, then
    paramGet_RATE); there is no param->guarded edge, hence no ABBA. This is the
    over-approximation the old whole-subtree model manufactured 106 times on a
    large deployment."""
    analyzer = analyze(
        graph_builder, "param_lock_cycle", flow_map_builder, "ParamLockCycle.cpp"
    )

    guarded = "RegTest.paramLoop"
    param = "RegTest.paramLoop <param>"
    # guarded -> param: schedIn holds the guarded mutex, then paramGet_RATE (leaf).
    assert (guarded, param) in analyzer.lock_edges
    assert analyzer.lock_kinds[param] == LockKind.PARAM
    # param -> guarded must NOT exist: parameterUpdated holds no param lock.
    assert (param, guarded) not in analyzer.lock_edges
    # param is a leaf: it has no outgoing edges at all, so it closes no cycle.
    assert not any(holder == param for holder, _ in analyzer.lock_edges)
    assert not any(
        LockKind.PARAM in analyzer._cycle_lock_kinds(f.cycle) for f in analyzer.findings
    )


# ----------------------------------------------------------------------
# (c) A call out through a Utils::Atomic handle
# ----------------------------------------------------------------------


def test_atomic_handle_call_takes_another_lock(graph_builder, flow_map_builder):
    """A guarded port reached through a locked atomic handle is an edge from the
    atomic's mutex to that guarded mutex."""
    analyzer = analyze(
        graph_builder, "atomic_handle", flow_map_builder, "AtomicHandle.cpp"
    )

    atomic = "RegTest.caller atomic:m_state"
    guarded = "RegTest.guardInst"
    assert (atomic, guarded) in analyzer.lock_edges
    assert analyzer.lock_kinds[atomic] == LockKind.ATOMIC
    # A real thread reaches the call, so the edge is attributed, not phantom.
    edge = analyzer.lock_edges[(atomic, guarded)]
    assert any(t.startswith("<thread:") for t in edge.threads)


# ----------------------------------------------------------------------
# (d) The re-entrant double-handle self-deadlock
# ----------------------------------------------------------------------


def test_reentrant_atomic_handle_self_deadlock(graph_builder, flow_map_builder):
    """Two locked handles on one atomic in a single full-expression self-deadlock"""
    analyzer = analyze(
        graph_builder, "atomic_reentrant", flow_map_builder, "AtomicReentrant.cpp"
    )

    from fprime_topology_analysis.guarded_port_analyzer import KIND_CODE

    finding = finding_of(analyzer, FindingKind.ATOMIC_REENTRANT)
    assert finding is not None
    assert finding.severity == Severity.ERROR
    assert finding.cycle == ["RegTest.reent atomic:m_state"]
    assert KIND_CODE[finding.kind] == rules.FTA_ATOMIC_REENTRANT
    # No second thread is needed for a re-entrant self-deadlock.
    assert "not recursive" in finding.detail


def test_report_names_the_lock_kinds(graph_builder, flow_map_builder):
    """The rendered report states which lock kinds a cycle spans"""
    analyzer = analyze(graph_builder, "mutex_abba", flow_map_builder, "MutexAbba.cpp")
    report = analyzer.format_report()

    assert "locks: guarded, mutex" in report
    assert rules.FTA_LOCK_ORDER_ABBA in report
    # The summary reports the lock-node span across contexts.
    assert "Lock-order nodes:" in report
