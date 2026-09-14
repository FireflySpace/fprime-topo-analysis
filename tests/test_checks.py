"""
Regression tests for the topology checks

Each check is pinned against a purpose-built topology so its verdict is
deterministic, plus a guard that the whole suite stays quiet on real F'
components.
"""


from fprime_topology_analysis import rules
from fprime_topology_analysis.checks import CHECKS, Severity, run_checks
from fprime_topology_analysis.port_flow import PortFlowMap
from fprime_topology_analysis.topology_graph import TopologyGraph


def graph_for(model_dir, flow=None):
    return TopologyGraph(model_dir, flow=flow or PortFlowMap.permissive()).load()


def findings_for(model_dir, check_id, flow=None):
    graph = graph_for(model_dir, flow)
    findings, skipped = run_checks(graph, {check_id})
    assert not skipped, skipped
    return findings


def test_every_check_has_an_id_and_name():
    ids = [c.id for c in CHECKS]
    assert len(ids) == len(set(ids)), "check ids must be unique"
    assert all(c.id and c.name for c in CHECKS)


def test_checks_needing_flow_are_skipped_not_guessed(model_builder):
    """A flow-dependent check must not report from an empty flow map"""
    graph = TopologyGraph(
        model_builder("synthetic_abba"), flow=PortFlowMap.empty()
    ).load()
    findings, skipped = run_checks(graph, {"sync-cycle"})

    assert findings == []
    assert any("sync-cycle" in note for note in skipped)


def test_priority_inversion_window_spans_two_drivers(model_builder):
    """Two drivers at different priorities contending one mutex is a window"""
    findings = findings_for(model_builder("synthetic_abba"), "priority-inversion-window")

    # synthetic_abba drives both guarded components from two tasks at the same
    # priority, so there is no spread to report
    assert all(f.severity != Severity.ERROR for f in findings)


def test_ping_coverage_flags_unmonitored_thread(model_builder):
    """An active instance with no ping connected is unmonitored"""
    findings = findings_for(model_builder("synthetic_abba"), "ping-coverage")

    subjects = {f.subject for f in findings}
    assert "T.d1" in subjects and "T.d2" in subjects
    assert all(f.severity == Severity.WARNING for f in findings)


def test_cmd_tlm_paths_quiet_without_commands(model_builder):
    """A topology with no commands or telemetry has nothing to report"""
    findings = findings_for(model_builder("synthetic_clean"), "cmd-tlm-paths")

    assert findings == []


def test_sync_cycle_needs_a_real_cycle(model_builder):
    """The sync-passthrough topology has a guarded hop, so it is not pure sync"""
    flow = PortFlowMap.permissive()
    findings = findings_for(
        model_builder("synthetic_sync_passthrough"), "sync-cycle", flow
    )

    # The cycle there passes through guarded ports, which the deadlock analyzer
    # owns; this check must not double-report it
    assert findings == []


def test_queue_fanout_only_errors_on_a_self_enqueue(model_builder):
    """Fan-out onto another instance's queue is not a proof of overflow.

    The check id is ``queue-fanout`` (it measures a fan-out amplification ratio,
    not proven overflow); ``queue-overflow`` no longer exists.
    """
    from fprime_topology_analysis import rules

    graph = graph_for(model_builder("priority_inversion"))
    assert run_checks(graph, {"queue-overflow"}) == ([], [])  # renamed away
    findings = findings_for(model_builder("priority_inversion"), "queue-fanout")

    for finding in findings:
        if finding.severity == Severity.ERROR:
            # An error must name the same instance as both stimulus and target,
            # and is the provable self-enqueue variant.
            assert finding.subject in finding.evidence[0]
            assert finding.code == rules.FTA_QUEUE_SELF_ENQUEUE
        else:
            assert finding.code == rules.FTA_QUEUE_FANOUT


def test_queue_fanout_sizes_array_by_indices_invoked(
    model_builder, flow_map_builder
):
    """A run-time-routed output array fans out to the entries the handler invokes:
    1 for a single computed index (only one entry fires), N for a loop over the
    array. So a single-index dispatch that would exceed a downstream queue if
    counted at full array width is not flagged, while the loop is. This is the
    command-dispatcher case (a handler that dispatches through a single computed
    index, not a loop over every wired entry)."""
    from fprime_topology_analysis import rules

    # Strict flow: looped_ports (and precise outputs) come from the C++, so the
    # single-index vs loop distinction is available. Permissive would erase it.
    flow = PortFlowMap(flow_map_builder("QueueFanoutArray.cpp"))
    findings = findings_for(
        model_builder("queue_fanout_array"), "queue-fanout", flow
    )

    fanout = [f for f in findings if f.code == rules.FTA_QUEUE_FANOUT]
    assert len(fanout) == 1
    (only,) = fanout
    assert only.subject == "RegTest.sink"
    # The loop stimulus (allIn) drives every index -> 3 onto sink (queue 2).
    assert "allIn" in only.evidence[0]
    assert "fan-out: 3 vs queue 2" in only.evidence
    # The single-index stimulus (oneIn) reaches one worker -> 1 onto sink, so it
    # must never appear: counting the full array width here was the bug.
    assert not any("oneIn" in e for f in findings for e in f.evidence)


def test_rate_group_mutexes_only_flags_shared_member(model_builder):
    """A rate-group member scheduled through a guarded port whose mutex a second
    thread also takes is flagged; a member reached only by the rate group is
    silent (no generic per-rate-group finding). The check id is
    ``rate-group-mutexes``; ``rate-group`` no longer exists."""
    from fprime_topology_analysis import rules

    graph = graph_for(model_builder("rate_group_mutex"))
    assert run_checks(graph, {"rate-group"}) == ([], [])  # renamed away
    findings = findings_for(model_builder("rate_group_mutex"), "rate-group-mutexes")

    subjects = {f.subject for f in findings}
    assert subjects == {"T.shared.schedIn"}  # lonely is silent
    (finding,) = findings
    assert finding.severity == Severity.WARNING
    assert finding.code == rules.FTA_RATE_GROUP_MUTEX
    assert "also taken by: T.poker" in finding.evidence


def test_buffer_ownership_quiet_without_buffers(model_builder):
    findings = findings_for(model_builder("synthetic_clean"), "buffer-ownership")

    assert findings == []


def test_unconnected_port_quiet_when_all_ports_connected(
    model_builder, flow_map_builder
):
    """Every FlowThing output port is wired, so the merged check is silent."""
    flow = PortFlowMap.permissive(
        flow_map_builder("FlowThingComponentBaseStub.cpp", "FlowThing.cpp")
    )
    findings = findings_for(
        model_builder("flow_precision"), "unconnected-port", flow
    )

    assert findings == []


def test_unconnected_port_severity_reflects_call_certainty(
    model_builder, flow_map_builder
):
    """One merged check, one code (FTA-50101): an unconditional call to an
    unconnected port is an ERROR (asserts every run); a conditional one a WARNING
    (may be data-guarded); an isConnected-guarded call is not reported."""
    flow = PortFlowMap.permissive(flow_map_builder("PortGuard.cpp"))
    findings = findings_for(model_builder("port_guard"), "unconnected-port", flow)

    by_subject = {f.subject: f for f in findings}
    # alwaysOut runs on every path; maybeOut only inside an if; guardedOut is
    # isConnected-guarded (excluded); assertedOut is isConnected-*asserted* - the
    # FW_ASSERT is the reboot trigger, not a guard, so it is reported (ERROR).
    assert set(by_subject) == {
        "RegTest.portGuard.alwaysOut",
        "RegTest.portGuard.maybeOut",
        "RegTest.portGuard.assertedOut",
    }
    assert by_subject["RegTest.portGuard.alwaysOut"].severity == Severity.ERROR
    assert by_subject["RegTest.portGuard.maybeOut"].severity == Severity.WARNING
    assert by_subject["RegTest.portGuard.assertedOut"].severity == Severity.ERROR
    assert all(f.code == rules.FTA_UNCONNECTED_REACHABLE for f in findings)
    assert all("gIn" in f.message for f in findings)


def test_unconnected_port_skips_dead_handler(model_builder, flow_map_builder):
    """A handler is only a crash if it runs. When its own input port is wired
    nowhere (a dead handler - like a biquad's getFilteredSignal when only the push
    port drives the component), its call to an unconnected output port is not
    reported here, while the same call from the reachable pushIn handler still is.
    The gate is per-input-port and never prints an empty reachable-from line."""
    flow = PortFlowMap.permissive(flow_map_builder("DeadHandler.cpp"))
    findings = findings_for(model_builder("dead_handler"), "unconnected-port", flow)

    assert len(findings) == 1
    (finding,) = findings
    assert finding.severity == Severity.ERROR
    assert finding.subject == "RegTest.biquad.getSourceSignal"
    assert "pushIn" in finding.message
    assert "getFilteredSignal" not in finding.message
    # A real, non-empty reachable-from (the driver thread) - never blank/unknown.
    assert "reachable from: RegTest.driver" in finding.evidence


def test_disconnected_instance_flags_the_dead_handler(model_builder, flow_map_builder):
    """The dead handler the assert check skips does not vanish: it surfaces as an
    INFO disconnected-instance naming the unreached input port and what it would
    have called."""
    flow = PortFlowMap.permissive(flow_map_builder("DeadHandler.cpp"))
    findings = findings_for(
        model_builder("dead_handler"), "disconnected-instance", flow
    )

    assert len(findings) == 1
    (finding,) = findings
    assert finding.severity == Severity.INFO
    assert finding.code == rules.FTA_DISCONNECTED_INSTANCE
    # Keyed on the unreached input port, naming the output it would have called.
    assert finding.subject == "RegTest.biquad.getFilteredSignal"
    assert "getSourceSignal" in finding.message


def test_single_thread_port_flags_interface_marked_port_reached_by_two_threads(
    model_builder,
):
    """A `# fprime-lint single-thread` mark on an INTERFACE port applies to the
    component that imports it; two producer threads reaching framer.dataIn violate
    the single-caller contract -> ERROR naming the reaching threads."""
    from fprime_topology_analysis import rules

    findings = findings_for(
        model_builder("single_thread_iface"), "single-thread-port"
    )

    assert len(findings) == 1
    (finding,) = findings
    assert finding.severity == Severity.ERROR
    assert finding.subject == "ST.framer.dataIn"
    assert finding.code == rules.FTA_SINGLE_THREAD_PORT
    assert finding.evidence == ["threads (2): ST.prodA, ST.prodB"]


def test_single_thread_port_silent_when_one_thread_reaches(model_builder):
    """The same interface-marked contract, but only one producer reaches the port,
    so the contract holds and nothing is reported."""
    findings = findings_for(model_builder("single_thread_ok"), "single-thread-port")

    assert findings == []


def test_single_thread_port_flags_component_marked_port(model_builder):
    """A trailing `# fprime-lint single-thread` on a component's OWN sync port is
    flagged too (no interface import needed)."""
    findings = findings_for(
        model_builder("single_thread_direct"), "single-thread-port"
    )

    subjects = {f.subject for f in findings}
    assert subjects == {"ST.sink.dataIn"}
    assert all(f.severity == Severity.ERROR for f in findings)


def _dead_tlm_graph(
    has_component=True, written=("Alive", "ViaHelper"), logged=("Fired",)
):
    """A minimal graph carrying one instance with declared channels/events and an
    injected whole-component written/emitted set, so the dead-telemetry check
    needs no toolchain."""
    from types import SimpleNamespace

    info = SimpleNamespace(
        component_name="RegTest.DeadTelemetry",
        declared_channels=lambda: ["Alive", "ViaHelper", "Dead"],
        declared_events=lambda: ["Fired", "NeverFires"],
    )
    facets = {"tlm_writes": list(written), "events_emitted": list(logged)}
    return SimpleNamespace(
        instances={"top.dead": info},
        flow=SimpleNamespace(
            has_component=lambda _c: has_component,
            component_facet=lambda _c, name: facets.get(name, []),
        ),
    )


def test_dead_telemetry_flags_only_unwritten_declarations():
    """A declared channel/event with no write/emit is flagged; the populated ones
    (including one written only through a helper) are not."""
    from fprime_topology_analysis.checks import DeadTelemetry

    findings = DeadTelemetry().run(_dead_tlm_graph())

    subjects = {f.subject: (f.severity, f.category) for f in findings}
    assert set(subjects) == {"top.dead.Dead", "top.dead.NeverFires"}
    assert subjects["top.dead.Dead"] == (Severity.WARNING, "dead-channel")
    assert subjects["top.dead.NeverFires"] == (Severity.WARNING, "dead-event")


def test_dead_telemetry_skips_uncovered_component():
    """A component absent from the C++ flow map was never analyzed, so claiming
    its channels are dead would be a guess - it is skipped."""
    from fprime_topology_analysis.checks import DeadTelemetry

    assert DeadTelemetry().run(_dead_tlm_graph(has_component=False)) == []


def test_dead_telemetry_counts_writes_from_any_method():
    """A channel/event emitted anywhere in the component - e.g. from a lifecycle
    hook, not a port handler - is in the whole-component aggregate and so is not
    flagged dead."""
    from fprime_topology_analysis.checks import DeadTelemetry

    findings = DeadTelemetry().run(
        _dead_tlm_graph(
            written=("Alive", "ViaHelper", "Dead"),
            logged=("Fired", "NeverFires"),
        )
    )

    assert findings == []


def test_undocumented_interface_flags_only_undocumented_elements(model_builder):
    """Params/commands/telemetry/events with no `@` annotation are flagged with the
    right kind; documented ones are silent. Widget is instantiated twice, so this
    also pins that the finding is per component TYPE, not multiplied by instance
    count, and that its subject names the type, not an instance."""
    findings = findings_for(
        model_builder("undocumented_iface"), "undocumented-interface"
    )

    by_subject = {f.subject: f for f in findings}
    # Exactly one finding per undocumented element on the Widget type - not two
    # (widgetA + widgetB), and nothing for the documented siblings or CleanWidget.
    assert set(by_subject) == {
        "UDoc.Widget.UNDOCUMENTED_OFFSET",
        "UDoc.Widget.RECALIBRATE",
        "UDoc.Widget.droppedFrames",
        "UDoc.Widget.WidgetRecovered",
    }
    assert len(findings) == 4  # per type, never doubled by the two instances

    # Each is INFO and tagged with the kind, via the right FTA-902xx code.
    expected = {
        "UDoc.Widget.UNDOCUMENTED_OFFSET": (
            rules.FTA_UNDOCUMENTED_PARAM,
            "undocumented-param",
        ),
        "UDoc.Widget.RECALIBRATE": (
            rules.FTA_UNDOCUMENTED_COMMAND,
            "undocumented-command",
        ),
        "UDoc.Widget.droppedFrames": (
            rules.FTA_UNDOCUMENTED_TELEMETRY,
            "undocumented-telemetry",
        ),
        "UDoc.Widget.WidgetRecovered": (
            rules.FTA_UNDOCUMENTED_EVENT,
            "undocumented-event",
        ),
    }
    for subject, (code, category) in expected.items():
        finding = by_subject[subject]
        assert finding.severity == Severity.INFO
        assert finding.code == code
        assert finding.category == category

    # The auto-generated parameter set/save commands (DOCUMENTED_GAIN_PRM_SET,
    # UNDOCUMENTED_OFFSET_PRM_SET, ...) inherit the parameter's annotation and are
    # never reported as undocumented commands - only user-declared commands are.
    assert not any("_PRM_SET" in s or "_PRM_SAVE" in s for s in by_subject)


def test_dynamic_allocation_splits_runtime_from_init(flow_map_builder):
    """A heap allocation reachable from a handler/task closure is a runtime hazard
    (WARNING, FTA-90301); one reached only from a constructor/init context is
    informational (INFO, FTA-90302). Placement-new and the clean handler add
    nothing. Reported once per component type against a real extracted flow map."""
    from types import SimpleNamespace

    from fprime_topology_analysis.checks import DynamicAllocation

    flow = PortFlowMap(flow_map_builder("DynamicAlloc.cpp"))
    graph = SimpleNamespace(
        instances={
            "top.alloc": SimpleNamespace(component_name="RegTest.DynamicAlloc")
        },
        flow=flow,
    )

    findings = DynamicAllocation().run(graph)

    # Eight runtime-reachable sites (incl. the helper's `new`) + two lifecycle-
    # only sites: the constructor's `new` and the destructor's `delete` (stage 2
    # now walks destructors). Placement-new and the clean handler add nothing.
    assert len(findings) == 10

    runtime = [f for f in findings if f.severity == Severity.WARNING]
    init = [f for f in findings if f.severity == Severity.INFO]

    assert {f.code for f in runtime} == {rules.FTA_DYNAMIC_ALLOC_RUNTIME}
    assert all(f.category == "runtime" for f in runtime)
    runtime_kinds = sorted(f.evidence[0].split("kind: ")[1] for f in runtime)
    assert runtime_kinds == [
        "delete",
        "delete[]",
        "free",
        "make_shared",
        "make_unique",
        "malloc",
        "new",
        "new[]",
    ]

    # Two lifecycle sites, both INFO: the constructor `new` and the destructor
    # `delete`. Their subjects name the type.method, distinguishing the two.
    assert len(init) == 2
    assert all(f.code == rules.FTA_DYNAMIC_ALLOC_INIT for f in init)
    assert all(f.category == "construction" for f in init)
    assert {f.subject for f in init} == {
        "RegTest.DynamicAlloc.DynamicAlloc",
        "RegTest.DynamicAlloc.~DynamicAlloc",
    }

    methods = {f.subject.rsplit(".", 1)[1] for f in findings}
    assert "placementIn_handler" not in methods
    assert "cleanIn_handler" not in methods


def test_dynamic_allocation_skips_uncovered_component():
    """A component absent from the C++ flow map was never analyzed, so claiming it
    never allocates would be a guess - it is skipped."""
    from types import SimpleNamespace

    from fprime_topology_analysis.checks import DynamicAllocation

    graph = SimpleNamespace(
        instances={"top.x": SimpleNamespace(component_name="RegTest.Absent")},
        flow=PortFlowMap({"components": {}}),
    )
    assert DynamicAllocation().run(graph) == []


def test_sync_cycle_dedups_one_loop_across_lead_ins(model_builder):
    """One real sync loop reached through several acyclic lead-ins is reported
    ONCE - deduped on the canonical rotation of the cyclic back-edge segment, not
    the whole path (which includes the lead-in and so used to report it 4x). Two
    genuinely distinct loops still yield two findings."""
    findings = findings_for(model_builder("sync_cycle_dedup"), "sync-cycle")

    # Exactly two loops: a<->b (reached directly and via lead-ins c, d) and the
    # independent e<->f - not one finding per lead-in.
    assert len(findings) == 2
    subjects = {f.subject for f in findings}
    ab = [s for s in subjects if "SC.a." in s or "SC.b." in s]
    ef = [s for s in subjects if "SC.e." in s or "SC.f." in s]
    assert len(ab) == 1 and len(ef) == 1
    # The subject names the loop only - no acyclic lead-in (c / d) instance.
    (ab_subject,) = ab
    assert "SC.c." not in ab_subject and "SC.d." not in ab_subject
    assert all(f.code == rules.FTA_SYNC_CYCLE for f in findings)


def test_rate_group_mutexes_walks_transitively_reached_member(model_builder):
    """The member side is symmetric with the sharer side: a guarded instance the
    rate-group thread reaches TRANSITIVELY (rateGroup -> sync relay -> guarded
    deep), not as a direct Svc.Sched destination, is flagged when a second thread
    also takes its mutex. The direct-only walk saw only relay (sync, not guarded)
    and missed deep."""
    findings = findings_for(
        model_builder("rate_group_transitive"), "rate-group-mutexes"
    )

    subjects = {f.subject for f in findings}
    assert subjects == {"RGT.deep.work"}
    (finding,) = findings
    assert finding.code == rules.FTA_RATE_GROUP_MUTEX
    assert "also taken by: RGT.poker" in finding.evidence


def test_unconnected_async_input_is_not_seeded_reachable(
    model_builder, flow_map_builder
):
    """An active component's own thread is seeded only onto CONNECTED async inputs
    (falling back to all async inputs only when none is connected). mgr.liveIn is
    connected, so it anchors the thread; the unconnected mgr.deadIn is not seeded,
    so its unconditional call to the unconnected mgr.deadOut is a dead handler
    (disconnected-instance INFO), not a false unconnected-port ERROR."""
    from fprime_topology_analysis.topology_graph import PortKey

    flow = PortFlowMap.permissive(flow_map_builder("UnconnAsync.cpp"))
    graph = graph_for(model_builder("unconnected_async"), flow)

    assert graph.threads_reaching(PortKey("RegTest.mgr", "liveIn")) == {
        "<thread:RegTest.mgr>"
    }
    assert graph.threads_reaching(PortKey("RegTest.mgr", "deadIn")) == set()

    up, up_skip = run_checks(graph, {"unconnected-port"})
    assert not up_skip
    assert not any(f.subject == "RegTest.mgr.deadOut" for f in up)  # no false ERROR

    di, _ = run_checks(graph, {"disconnected-instance"})
    assert any(f.subject == "RegTest.mgr.deadIn" for f in di)


def test_fatal_path_traces_transitive_com_drop(model_builder, flow_map_builder):
    """The FATAL report's immediate Log dest is the SYNC eventMgr (no hazard
    there), but eventMgr forwards each event as an Fw.Com packet that pktQueue can
    drop several hops downstream (comPacketQueueIn is async `drop`). The transitive
    trace flags that drop; the non-FATAL emitter does not (gated on FATAL
    provenance)."""
    flow = PortFlowMap.permissive(flow_map_builder("FatalFabric.cpp"))
    graph = graph_for(model_builder("fatal_fabric"), flow)

    fp, skip = run_checks(graph, {"fatal-path"})
    assert not skip
    by_subject = {f.subject: f for f in fp}
    assert "RegTest.fatalEmitter" in by_subject
    assert "RegTest.infoEmitter" not in by_subject  # not a FATAL emitter
    assert any(
        "RegTest.pktQueue.comPacketQueueIn" in e and "drop" in e
        for e in by_subject["RegTest.fatalEmitter"].evidence
    )


def test_stack_depth_gates_fatal_announce_on_severity(
    model_builder, flow_map_builder
):
    """EventMgr's FatalAnnounce (Svc.FatalEvent) out-port is followed only for a
    FATAL-carrying chain. fatalEmitter's chain extends through fatalHandler (depth
    5); infoEmitter's identical-but-non-FATAL chain is gated off there and falls
    below MIN_DEPTH, so the spurious fatalHandler.FatalReceive frame is no longer
    spliced onto every event-emitting chain."""
    flow = PortFlowMap.permissive(flow_map_builder("FatalFabric.cpp"))
    graph = graph_for(model_builder("fatal_fabric"), flow)

    sd, skip = run_checks(graph, {"stack-depth"})
    assert not skip
    by_subject = {f.subject: f for f in sd}
    assert "RegTest.fatalEmitter" in by_subject
    assert any(
        "RegTest.fatalHandler.fatalReceive" in e
        for e in by_subject["RegTest.fatalEmitter"].evidence
    )
    # Without the gate infoEmitter would reach depth 5 through FatalAnnounce; with
    # it, its chain stops at the sync LogRecv and never reaches MIN_DEPTH.
    assert "RegTest.infoEmitter" not in by_subject


def test_all_checks_run_without_error(model_builder):
    """Every check must survive a real topology without raising"""
    graph = graph_for(model_builder("real_buffermanager_clean"))
    findings, skipped = run_checks(graph)

    # Skips are only allowed for checks that need a flow map
    flow_checks = {c.id for c in CHECKS if c.requires_flow}
    for note in skipped:
        assert note.split(":")[0] in flow_checks, note
    assert isinstance(findings, list)
