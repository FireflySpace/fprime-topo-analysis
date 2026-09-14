"""
Regression tests for member data race detection

The check answers "which threads reach this member, and does any of them write
it without holding the component mutex". These tests pin the three ways an
access pattern is safe, so the check does not drift into reporting them.
"""

from fprime_topology_analysis import rules
from fprime_topology_analysis.checks import (
    DataRace,
    MemberAccess,
    Severity,
    _thread_list,
)
from fprime_topology_analysis.port_flow import PortFlowMap
from fprime_topology_analysis.topology_graph import (
    UNKNOWN_THREAD,
    SyncKind,
    TopologyGraph,
)


def test_shared_reads_are_not_a_race():
    """Two threads reading one member is safe"""
    accesses = [
        MemberAccess("a", SyncKind.SYNC, frozenset({"<thread:x>"}), False),
        MemberAccess("b", SyncKind.SYNC, frozenset({"<thread:y>"}), False),
    ]
    assert DataRace().classify("inst", "C::m_v", accesses) is None


def test_one_thread_is_not_a_race():
    """A member only one thread touches cannot race, even when written"""
    accesses = [
        MemberAccess("a", SyncKind.SYNC, frozenset({"<thread:x>"}), True),
        MemberAccess("b", SyncKind.SYNC, frozenset({"<thread:x>"}), False),
    ]
    assert DataRace().classify("inst", "C::m_v", accesses) is None


def test_all_guarded_is_not_a_race():
    """The component mutex serializes guarded handlers with each other"""
    accesses = [
        MemberAccess("a", SyncKind.GUARDED, frozenset({"<thread:x>"}), True),
        MemberAccess("b", SyncKind.GUARDED, frozenset({"<thread:y>"}), True),
    ]
    assert DataRace().classify("inst", "C::m_v", accesses) is None


def test_all_async_is_not_a_race():
    """Async handlers are serialized by the instance's own queue"""
    accesses = [
        MemberAccess("a", SyncKind.ASYNC, frozenset({"<thread:inst>"}), True),
        MemberAccess("b", SyncKind.ASYNC, frozenset({"<thread:inst>"}), True),
    ]
    assert DataRace().classify("inst", "C::m_v", accesses) is None


def test_write_from_two_threads_is_a_race():
    """An async handler and a sync handler on different threads both writing"""
    accesses = [
        MemberAccess("cmd", SyncKind.ASYNC, frozenset({"<thread:inst>"}), True),
        MemberAccess("sched", SyncKind.SYNC, frozenset({"<thread:driver>"}), True),
    ]
    finding = DataRace().classify("inst", "C::m_injectError", accesses)

    assert finding is not None
    assert finding.severity == Severity.WARNING
    assert finding.subject == "inst.m_injectError"
    # The evidence names the threads (unwrapped); the instance's own thread shows
    # as "self" rather than repeating the instance name.
    assert finding.evidence[0] == "threads (2): driver, self"


def test_command_registration_write_is_not_a_race():
    """A Fw.CmdReg handler builds the dispatch table at startup, single-threaded,
    so its write is excluded - only the runtime read of the (then stable) table
    remains, which alone is not a race."""
    from types import SimpleNamespace

    from fprime_topology_analysis.checks import CMD_REG_TYPE

    info = SimpleNamespace(
        component_name="RegTest.Dispatcher",
        input_ports={
            "cmdReg": {SyncKind.GUARDED},
            "seqIn": {SyncKind.SYNC},
        },
        port_types={"cmdReg": CMD_REG_TYPE, "seqIn": "Fw.Com"},
        flow_entries=lambda port, _kind: [port],
        # No parameter hooks exercised here; the param-hook path early-returns.
        cmd_port=None,
    )
    facets = {
        ("cmdReg", "fields_written"): ["C::m_entryTable"],
        ("seqIn", "fields_read"): ["C::m_entryTable"],
    }
    graph = SimpleNamespace(
        trampoline_entries=lambda _name: set(),
        threads_reaching=lambda _port: {"<thread:x>"},
        flow=SimpleNamespace(
            facet=lambda _comp, entry, name: facets.get((entry, name), []),
            held_locks=lambda _comp, _entry: [],
        ),
    )

    access = DataRace()._access_map(graph, "dispatcher", info)

    # The registration write is dropped; only the runtime read is recorded.
    assert [a.writes for a in access["C::m_entryTable"]] == [False]
    assert DataRace().classify("dispatcher", "C::m_entryTable", access["C::m_entryTable"]) is None


def test_evidence_caps_a_huge_thread_fan_in():
    """A member reached by hundreds of threads (a command dispatcher's table)
    must not dump every name; the count already conveys the fan-in."""
    many = {f"<thread:t{i:03d}>" for i in range(50)}

    line = _thread_list(many)

    assert "<thread:" not in line  # the wrapper is stripped; they are all threads
    assert "(+38 more)" in line  # 50 - 12 capped
    assert line.count(", ") == 12  # 12 names shown (11 gaps + the "(+..." gap)
    # A normal handful is listed in full, unwrapped.
    assert _thread_list({"<thread:a>", "<thread:b>"}) == "a, b"


def test_unattributed_caller_is_not_a_proven_race():
    """<unknown> - an unattributed caller - must never stand in for a second
    thread in the PROVEN-race gate (that manufactured the old false positives).

    Stage 2 no longer *silently drops* it, though: a member one real thread
    writes plus an accessor reached only by <unknown> is surfaced at the INFO
    'latent (thread unresolved)' tier, so a real hazard whose second thread is
    unattributed is not lost - without joining the WARNING pile."""
    accesses = [
        MemberAccess("run", SyncKind.SYNC, frozenset({"<thread:x>"}), True),
        MemberAccess("drv", SyncKind.SYNC, frozenset({UNKNOWN_THREAD}), True),
    ]
    finding = DataRace().classify("inst", "C::m_v", accesses)
    # Not the proven-race WARNING - it is the latent INFO tier.
    assert finding is not None
    assert finding.severity == Severity.INFO
    assert finding.code == rules.FTA_DATA_RACE_LATENT
    assert finding.code != rules.FTA_DATA_RACE


def test_finding_lists_writers_and_readers_with_their_threads():
    """No kind split - just who accesses the member, grouped writers vs readers,
    each with the threads that reach it."""
    accesses = [
        MemberAccess("a", SyncKind.SYNC, frozenset({"<thread:x>"}), True),
        MemberAccess("b", SyncKind.SYNC, frozenset({"<thread:y>"}), False),
    ]
    finding = DataRace().classify("i", "C::m", accesses)

    assert finding is not None
    assert finding.category is None
    assert "writers:" in finding.evidence
    assert "readers:" in finding.evidence
    assert any("a [sync] - x" in line for line in finding.evidence)
    assert any("b [sync] - y" in line for line in finding.evidence)


def test_guarded_write_with_unguarded_read_is_still_a_race():
    """A guarded writer and an unguarded reader is unsynchronized shared state -
    the reader can see a partial value - so it is still reported (as a warning)."""
    accesses = [
        MemberAccess("reg", SyncKind.GUARDED, frozenset({"<thread:x>"}), True),
        MemberAccess("run", SyncKind.ASYNC, frozenset({"<thread:y>"}), False),
    ]
    finding = DataRace().classify("inst", "C::m_table", accesses)

    assert finding is not None
    assert finding.severity == Severity.WARNING


def test_real_ref_race_is_found(model_builder):
    """The check runs end to end and names threads for each access"""
    graph = TopologyGraph(
        model_builder("real_buffermanager_clean"), flow=PortFlowMap.permissive()
    ).load()
    findings = DataRace().run(graph)

    for finding in findings:
        assert finding.evidence[0].startswith("threads (")


def test_alias_and_array_writes_via_helper_are_raced(model_builder, flow_map_builder):
    """End to end: the RaceAlias fixture's dataIn mutates m_sequenceCounters only
    through a helper via a reference alias to an array element, and is reached by
    two threads in data_race_alias.fpp. With the extractor's alias/array-element
    write fix, that member (and a direct m_arr[i] store) now shows as a two-thread
    race - the reference-alias write miss."""
    flow = PortFlowMap(flow_map_builder("RaceAlias.cpp"))
    graph = TopologyGraph(model_builder("data_race_alias"), flow=flow).load()

    raced = {f.subject for f in DataRace().run(graph)}

    assert "RegTest.framer.m_sequenceCounters" in raced  # reference-alias-in-helper
    assert "RegTest.framer.m_directCounts" in raced        # direct member-array store
    assert "RegTest.framer.m_framesProcessed" in raced     # direct write (baseline)


def test_param_hook_lock_does_not_combine_with_the_guarded_mutex():
    """A guarded handler holds the component (guarded-port) mutex; parameterUpdated
    holds m_paramLock. Different locks, so they do not mutually exclude - a member
    both write is a race, even though each access is itself 'locked'. This is the
    self-sync fix that stops the guarded mutex from covering the param hook."""
    from fprime_topology_analysis.checks import PARAM_LOCK

    accesses = [
        MemberAccess("comRead", SyncKind.GUARDED, frozenset({"<thread:drv>"}), True),
        MemberAccess(
            "parameterUpdated",
            SyncKind.SYNC,
            frozenset({"<thread:cmdSrc>"}),
            True,
            locks=(PARAM_LOCK,),
        ),
    ]
    finding = DataRace().classify("tee", "C::m_container", accesses)

    assert finding is not None
    assert finding.severity == Severity.WARNING
    # Two hooks that both run under m_paramLock, by contrast, are serialized.
    both_param = [
        MemberAccess("a", SyncKind.SYNC, frozenset({"<thread:x>"}), True, (PARAM_LOCK,)),
        MemberAccess("b", SyncKind.SYNC, frozenset({"<thread:y>"}), True, (PARAM_LOCK,)),
    ]
    assert DataRace().classify("tee", "C::m_container", both_param) is None


def test_async_pumped_under_guarded_shares_the_guarded_mutex():
    """An async handler pumped from a guarded handler runs with the guarded mutex
    held, so its write and a guarded reader on another thread are serialized - an
    async handler pumped from a guarded tick. The same handler pumped from a SYNC
    handler holds no lock, so it is a race. The distinction is exactly the injected
    guarded lock."""
    from fprime_topology_analysis.checks import GUARDED_LOCK

    under_guarded = [
        MemberAccess("tick", SyncKind.GUARDED, frozenset({"<thread:cmd>"}), False),
        MemberAccess(
            "recv", SyncKind.ASYNC, frozenset({"<thread:rg>"}), True,
            locks=(GUARDED_LOCK,),  # pumped under the guarded tick
        ),
    ]
    assert DataRace().classify("gp", "C::m_accum", under_guarded) is None

    under_sync = [
        MemberAccess("read", SyncKind.GUARDED, frozenset({"<thread:cmd>"}), False),
        MemberAccess("recv", SyncKind.ASYNC, frozenset({"<thread:rg>"}), True),
    ]
    finding = DataRace().classify("hz", "C::m_accum", under_sync)
    assert finding is not None and finding.severity == Severity.WARNING


def test_pump_held_locks_are_the_guarded_mutex_only_for_a_guarded_pump():
    """_pump_held_locks gives the guarded mutex when the queue is pumped from a
    guarded handler, and nothing when pumped from a sync handler."""
    from types import SimpleNamespace

    from fprime_topology_analysis.checks import GUARDED_LOCK

    def info(pump_kind):
        return SimpleNamespace(
            is_queued=True,
            input_ports={"schedIn": {pump_kind}, "dataIn": {SyncKind.ASYNC}},
            flow_entries=lambda port, _kind: [port],
            component_name="C",
        )

    graph = SimpleNamespace(
        flow=SimpleNamespace(
            handler_pumps_queue=lambda _c, entry: entry == "schedIn"
        )
    )

    assert DataRace._pump_held_locks(graph, info(SyncKind.GUARDED)) == frozenset(
        {GUARDED_LOCK}
    )
    assert DataRace._pump_held_locks(graph, info(SyncKind.SYNC)) == frozenset()


def test_param_hook_touch_is_raced_against_guarded_port(
    model_builder, flow_map_builder
):
    """End to end: parameterUpdated is reached from the SET_<PARAM> command path,
    so its touch of a plain member runs on the command thread (cmdSrc) under
    m_paramLock - not the guarded-port mutex the com-read path (comSrc thread)
    holds. Two threads, two different locks, one plain member: a race the port
    model alone misses."""
    flow = PortFlowMap(flow_map_builder("ParamHookRace.cpp"))
    graph = TopologyGraph(model_builder("param_hook_race"), flow=flow).load()

    raced = {f.subject for f in DataRace().run(graph)}

    assert "RegTest.tee.m_container" in raced


def _handler(ports, **extra):
    return {"opaque": False, "ports": ports, **extra}


def test_queued_component_runs_async_handlers_on_its_pump_thread(model_builder):
    """A queued component has no thread of its own. Its queue-draining sched
    handler and its async data handler both run on the thread that pumps it (the
    rate group), so a member both write is not a two-thread race. An active
    component of the same shape runs its async handler on its own thread, so the
    same member there IS a race - proving this is the queued fix, not a blanket
    suppression."""
    flow = PortFlowMap(
        {
            "version": 2,
            "components": {
                "QP::RateGroup": {
                    "handlers": {"run": _handler(["sched", "data"])},
                },
                "QP::Worker": {
                    "handlers": {
                        # schedIn drains the queue and bumps the same counter the
                        # async handler writes - the old false-positive shape.
                        "schedIn": _handler(
                            [],
                            fields_written=["QP::Worker::m_count"],
                            pumps_queue=True,
                        ),
                        "dataIn": _handler([], fields_written=["QP::Worker::m_count"]),
                    },
                },
                "QP::ActiveWorker": {
                    "handlers": {
                        "schedIn": _handler(
                            [], fields_written=["QP::ActiveWorker::m_count"]
                        ),
                        "dataIn": _handler(
                            [], fields_written=["QP::ActiveWorker::m_count"]
                        ),
                    },
                },
            },
        }
    )
    graph = TopologyGraph(model_builder("queued_pump"), flow=flow).load()

    names = set(graph.instances)
    worker = next(n for n in names if n.rpartition(".")[2] == "worker")
    active = next(n for n in names if n.rpartition(".")[2] == "activeWorker")
    rg = next(n for n in names if n.rpartition(".")[2] == "rg")

    # The queued worker's async handlers are attributed to the pump thread, which
    # is the rate group's - never a phantom <thread:worker>.
    assert graph.pump_threads(worker) == {f"<thread:{rg}>"}

    raced = {
        f.subject.rpartition(".")[0]
        for f in DataRace().run(graph)
        if f.subject.endswith(".m_count")
    }
    assert worker not in raced  # both handlers on the rate group thread
    assert active in raced  # dataIn on its own thread, schedIn on the rate group
