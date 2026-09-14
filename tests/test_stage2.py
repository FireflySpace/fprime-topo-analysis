"""Stage-2 regression tests: thread-origin attribution + lock-protocol modeling.

Each test pins one stage-2 behavior so its verdict is deterministic:

* the shared ``origin_instance`` parser and the default task-priority baseline
  (the thread-origin under-attribution fixes);
* priority-inheritance detection from the build, and its effect on the
  priority-inversion-window and rate-group-mutex checks;
* cpu-affinity firing on a pin + a default-affinity thread (was a structural
  zero);
* ping-coverage flagging a passive component's Os::Task driver thread;
* the disconnected-instance floating pass;
* stack-depth rooting at a queued pump;
* destructor allocation capture and the blocking-call cost facet.

The check-policy tests use small hand-built graphs (as the dead-telemetry and
dynamic-allocation tests do) so they need no FPP/clang toolchain; the ones that
exercise real traversal use a purpose-built topology / C++ fixture.
"""

import json
from types import SimpleNamespace

from fprime_topology_analysis import rules
from fprime_topology_analysis.checks import (
    Check,
    CpuAffinity,
    DataRace,
    DisconnectedInstance,
    MemberAccess,
    PingCoverage,
    PriorityInversionWindow,
    RateGroupMutexSharing,
    Severity,
    run_checks,
)
from fprime_topology_analysis.port_flow import PortFlowMap
from fprime_topology_analysis.topology_graph import (
    TASK_PRIORITY_DEFAULT,
    UNKNOWN_THREAD,
    SyncKind,
    TopologyGraph,
    origin_instance,
)


# ----------------------------------------------------------------------
# Item 2: shared <thread:...> origin parser
# ----------------------------------------------------------------------


def test_origin_instance_parses_task_and_own_thread():
    # A spawned Os::Task origin drops its :routine suffix down to the instance.
    assert origin_instance("<thread:udpDrv1:readTask>") == "udpDrv1"
    assert origin_instance("<thread:top.udpDrv1:readTask>") == "top.udpDrv1"
    # An own-thread origin is just the instance.
    assert origin_instance("<thread:dispatcher>") == "dispatcher"
    # Non-thread tokens have no instance.
    assert origin_instance(UNKNOWN_THREAD) is None
    assert origin_instance("plain") is None


# ----------------------------------------------------------------------
# Items 2 + 3: thread_priority resolves task origins and defaults a baseline
# ----------------------------------------------------------------------


def test_thread_priority_resolves_task_origin_and_defaults_baseline():
    graph = SimpleNamespace(
        instances={
            "udpDrv1": SimpleNamespace(task_priority=90),
            "dispatcher": SimpleNamespace(task_priority=None),
        }
    )
    # A spawned Os::Task origin now resolves to its instance's priority - the old
    # parser left "udpDrv1:readTask" behind and silently returned None.
    assert Check.thread_priority(graph, "<thread:udpDrv1:readTask>") == 90
    assert Check.thread_priority(graph, "<thread:udpDrv1>") == 90
    # No explicit priority -> ranked default baseline (below every explicit one),
    # never None, so the thread still has a place in the priority order.
    assert Check.thread_priority(graph, "<thread:dispatcher>") == TASK_PRIORITY_DEFAULT
    assert TASK_PRIORITY_DEFAULT < 0
    # A non-thread token still has no priority.
    assert Check.thread_priority(graph, UNKNOWN_THREAD) is None


# ----------------------------------------------------------------------
# Item 4: priority-inheritance detection from the linked Os mutex source
# ----------------------------------------------------------------------


def _extractor_for(tmp_path, files):
    """A CallGraphExtractor over a compile_commands naming ``files`` (rel path ->
    contents). No libclang parse is needed to call _detect_priority_inheritance."""
    from fprime_topology_analysis.component_call_graph import CallGraphExtractor

    entries = []
    for rel, contents in files.items():
        path = tmp_path / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(contents)
        entries.append(
            {"directory": str(tmp_path), "file": str(path), "arguments": ["c++"]}
        )
    cc = tmp_path / "compile_commands.json"
    cc.write_text(json.dumps(entries))
    return CallGraphExtractor(compile_commands=cc, system_includes=[])


def test_priority_inheritance_detected_from_posix_mutex(tmp_path):
    ex = _extractor_for(
        tmp_path,
        {
            "Os/Posix/Mutex.cpp": (
                "pthread_mutexattr_setprotocol(&a, PTHREAD_PRIO_INHERIT);"
            ),
            # A Stub layer is present but must be ignored (never the real protocol).
            "Os/Stub/Mutex.cpp": "// no protocol here",
        },
    )
    assert ex._detect_priority_inheritance() is True


def test_priority_inheritance_false_when_no_inherit(tmp_path):
    ex = _extractor_for(tmp_path, {"Os/Posix/Mutex.cpp": "// plain mutex, no protocol"})
    assert ex._detect_priority_inheritance() is False


def test_priority_inheritance_none_when_only_stub(tmp_path):
    # Only the Stub layer is compiled: the protocol is undetermined, so a consumer
    # keeps its WARNING rather than suppressing on an unproven bound.
    ex = _extractor_for(
        tmp_path, {"Os/Stub/Mutex.cpp": "PTHREAD_PRIO_INHERIT  // stub, ignored"}
    )
    assert ex._detect_priority_inheritance() is None


# ----------------------------------------------------------------------
# Item 4: priority-inversion-window downgraded under priority inheritance
# ----------------------------------------------------------------------


def _mutex_contention_graph(priority_inheritance):
    """One guarded instance whose mutex is taken by two threads 20 priority
    levels apart, with a settable priority-inheritance protocol."""
    mtx = SimpleNamespace(guarded_entries=lambda: ["gIn"], component_name="Mtx")
    holder = SimpleNamespace(guarded_entries=list)
    origins = {"<thread:top.hi>", "<thread:top.lo>"}
    return SimpleNamespace(
        instances={
            "top.mtx": mtx,
            "top.hi": SimpleNamespace(task_priority=100, guarded_entries=list),
            "top.lo": SimpleNamespace(task_priority=80, guarded_entries=list),
        }
        | {"_": holder},
        threads_reaching=lambda key: set(origins) if key.port == "gIn" else set(),
        flow=SimpleNamespace(priority_inheritance=priority_inheritance),
    )


def test_priority_inversion_window_downgraded_to_info_under_pi():
    findings = PriorityInversionWindow().run(_mutex_contention_graph(True))
    assert len(findings) == 1
    assert findings[0].severity == Severity.INFO
    assert any("priority inheritance in effect" in e for e in findings[0].evidence)


def test_priority_inversion_window_warns_without_pi():
    findings = PriorityInversionWindow().run(_mutex_contention_graph(False))
    assert len(findings) == 1
    # Spread of 20 (>= 10) and no priority inheritance -> unbounded -> WARNING.
    assert findings[0].severity == Severity.WARNING
    assert findings[0].code == rules.FTA_PRIORITY_WINDOW


# ----------------------------------------------------------------------
# Item 5: cpu-affinity fires on a pin + default-affinity, not just two pins
# ----------------------------------------------------------------------


def _cpu_graph(origins, cpus):
    mtx = SimpleNamespace(guarded_entries=lambda: ["gIn"])
    instances = {"top.mtx": mtx}
    for name, cpu in cpus.items():
        instances[name] = SimpleNamespace(cpu=cpu, guarded_entries=list)
    return SimpleNamespace(
        instances=instances,
        threads_reaching=lambda key: set(origins) if key.port == "gIn" else set(),
    )


def test_cpu_affinity_fires_on_pin_plus_default_affinity():
    graph = _cpu_graph(
        {"<thread:top.rg>", "<thread:top.disp>"},
        {"top.rg": 0, "top.disp": None},  # one pinned, one default (wildcard)
    )
    findings = CpuAffinity().run(graph)
    assert len(findings) == 1
    assert findings[0].severity == Severity.INFO
    assert findings[0].subject == "top.mtx"
    assert any("cpu 0" in e for e in findings[0].evidence)
    assert any("default affinity" in e for e in findings[0].evidence)


def test_cpu_affinity_silent_when_all_default_affinity():
    # No explicit pin anywhere: plain scheduler default, not an affinity fact.
    graph = _cpu_graph(
        {"<thread:top.a>", "<thread:top.b>"}, {"top.a": None, "top.b": None}
    )
    assert CpuAffinity().run(graph) == []


def test_cpu_affinity_fires_on_two_distinct_pins():
    graph = _cpu_graph(
        {"<thread:top.a>", "<thread:top.b>"}, {"top.a": 0, "top.b": 1}
    )
    (finding,) = CpuAffinity().run(graph)
    assert "different CPUs" in finding.message


# ----------------------------------------------------------------------
# Item 1: ping-coverage flags a passive component's Os::Task driver thread
# ----------------------------------------------------------------------


def _passive_graph(tasks):
    info = SimpleNamespace(
        is_own_thread=False,
        is_queued=False,
        component_name="Drv",
        kind="passive",
        port_types={},
        input_ports={},
        output_ports=[],
    )
    return SimpleNamespace(
        instances={"top.drv": info},
        flow=SimpleNamespace(tasks_for=lambda _c: tasks),
        connected_inputs=lambda: set(),
    )


def test_ping_coverage_flags_passive_driver_task():
    findings = PingCoverage().run(_passive_graph([{"name": "readTask"}]))
    assert len(findings) == 1
    assert findings[0].code == rules.FTA_PING_TASK_UNMONITORED
    assert findings[0].severity == Severity.WARNING
    assert findings[0].subject == "top.drv"
    assert "readTask" in findings[0].message


def test_ping_coverage_silent_for_passive_without_task():
    assert PingCoverage().run(_passive_graph([])) == []


# ----------------------------------------------------------------------
# Item 1: disconnected-instance floating pass
# ----------------------------------------------------------------------


def test_floating_instance_flagged_when_no_thread_reaches():
    def port_set():
        return {"in": set()}

    graph = SimpleNamespace(
        instances={
            "top.floating": SimpleNamespace(
                input_ports=port_set(), output_ports=[], kind="passive"
            ),
            "top.live": SimpleNamespace(
                input_ports=port_set(), output_ports=[], kind="passive"
            ),
            "top.driver": SimpleNamespace(
                input_ports={}, output_ports=["out"], kind="active"
            ),
        },
        thread_origins=lambda: {"<thread:top.driver>"},
        threads_reaching=lambda key: (
            {"<thread:top.driver>"} if key.instance == "top.live" else set()
        ),
    )
    findings = DisconnectedInstance()._floating_instances(graph, set())
    subjects = {f.subject for f in findings}
    # top.floating: no thread reaches it -> flagged. top.live: reached -> not.
    # top.driver: is itself a thread of control -> not.
    assert subjects == {"top.floating"}
    assert findings[0].code == rules.FTA_FLOATING_INSTANCE
    assert findings[0].severity == Severity.INFO


# ----------------------------------------------------------------------
# Item 1: stack-depth roots at a queued pump (real topology)
# ----------------------------------------------------------------------


def _findings(model_dir, check_id, flow=None):
    graph = TopologyGraph(model_dir, flow=flow or PortFlowMap.permissive()).load()
    findings, skipped = run_checks(graph, {check_id})
    assert not skipped, skipped
    return findings


def test_stack_depth_roots_at_queued_pump(model_builder):
    findings = _findings(model_builder("stack_depth_queued"), "stack-depth")
    by_subject = {f.subject: f for f in findings}
    # The queued pump's async handler runs pump -> a -> b -> c -> d (5 components)
    # inline on the pump thread's stack. The old active-only check saw none of it.
    assert "SD.pump" in by_subject
    assert "5 components" in by_subject["SD.pump"].message
    # The active rate group's own chain stops at the async hop into the pump, so
    # it is too shallow (1) to report.
    assert "SD.rg" not in by_subject


# ----------------------------------------------------------------------
# Item 4b: rate-group-mutexes fold the priority-inheritance bound in
# ----------------------------------------------------------------------


def test_rate_group_mutex_downgraded_under_pi(graph_builder):
    graph = graph_builder("rate_group_mutex")
    graph.flow.priority_inheritance = True  # trivial critical section, PI bounds it
    (finding,) = RateGroupMutexSharing().run(graph)
    assert finding.severity == Severity.INFO
    assert any("bounds the stall" in e for e in finding.evidence)


def test_rate_group_mutex_warns_without_pi(graph_builder):
    graph = graph_builder("rate_group_mutex")
    graph.flow.priority_inheritance = False
    (finding,) = RateGroupMutexSharing().run(graph)
    assert finding.severity == Severity.WARNING


# ----------------------------------------------------------------------
# Item 4b: the blocking-call cost facet (extractor)
# ----------------------------------------------------------------------


def test_blocking_calls_facet_records_file_reads(flow_map_builder):
    flow = PortFlowMap(flow_map_builder("BlockingIo.cpp"))
    load = flow.facet("RegTest.BlockingIo", "loadIn", "blocking_calls")
    get = flow.facet("RegTest.BlockingIo", "getIn", "blocking_calls")
    # loadIn -> readFile() -> fopen/fread: rolled up over the closure.
    assert "fopen" in load
    assert "fread" in load
    # getIn only touches state: no blocking cost.
    assert get == []


# ----------------------------------------------------------------------
# Item 6: latent (thread-unresolved) data-race tier
# ----------------------------------------------------------------------


def _access(handler, kind, threads, writes):
    return MemberAccess(
        handler=handler, kind=kind, threads=frozenset(threads), writes=writes,
        locks=(), port=handler,
    )


def test_data_race_latent_tier_for_unresolved_second_thread():
    # Own async thread writes; a guarded getter reached ONLY by <unknown> reads.
    # The proven-race gate drops the getter (one real thread), so the hazard was
    # silently lost; it now surfaces at INFO instead.
    accesses = [
        _access("run", SyncKind.ASYNC, {"<thread:top.c>"}, writes=True),
        _access("getX", SyncKind.GUARDED, {UNKNOWN_THREAD}, writes=False),
    ]
    finding = DataRace().classify("top.c", "C::m_x", accesses)
    assert finding is not None
    assert finding.severity == Severity.INFO
    assert finding.code == rules.FTA_DATA_RACE_LATENT
    assert finding.category == "latent"
    assert "getX" in finding.evidence[1]


def test_data_race_latent_absent_without_any_real_thread():
    # Both accessors unattributed: nothing to pair against, so not flagged (this
    # is exactly the old <unknown>-flood shape the tier must NOT resurrect).
    accesses = [
        _access("getX", SyncKind.GUARDED, {UNKNOWN_THREAD}, writes=True),
        _access("getY", SyncKind.GUARDED, {UNKNOWN_THREAD}, writes=False),
    ]
    assert DataRace().classify("top.c", "C::m_x", accesses) is None


def test_data_race_proven_race_stays_warning_not_latent():
    # Two distinct real threads: still the proven-race WARNING, never demoted.
    accesses = [
        _access("run", SyncKind.ASYNC, {"<thread:top.c>"}, writes=True),
        _access("getX", SyncKind.SYNC, {"<thread:top.other>"}, writes=False),
    ]
    finding = DataRace().classify("top.c", "C::m_x", accesses)
    assert finding.severity == Severity.WARNING
    assert finding.code == rules.FTA_DATA_RACE
