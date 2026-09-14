"""
Regression tests for the C++ component call graph extractor

The extractor answers the question the FPP model cannot: which output ports does
a given handler actually invoke? These tests pin down transitive resolution
through private helpers and through generated helpers, and the soundness
fallback for calls libclang cannot resolve.
"""

from pathlib import Path
from types import SimpleNamespace

import pytest

from fprime_topology_analysis.component_call_graph import (
    CallGraphExtractor,
    MethodInfo,
    _UnitResult,
    detect_host_libclang,
)
from fprime_topology_analysis.port_flow import PortFlowMap, UnresolvedFlowError


def handlers_of(flow_map, component):
    return flow_map["components"][component]["handlers"]


def test_extract_args_tolerates_gcc_only_warning_flags():
    # A GCC compile database carries -W flags clang rejects, and
    # -Werror would turn "unknown warning option" into a hard parse failure.
    extractor = CallGraphExtractor(
        Path("compile_commands.json"), system_includes=[], jobs=1
    )
    entry = {
        "file": "Foo.cpp",
        "arguments": [
            "g++",
            "-Werror",
            "-Werror=maybe-uninitialized",
            "-Wno-stringop-overflow",
            "-std=c++17",
            "-c",
            "Foo.cpp",
        ],
    }

    args = extractor._extract_args(entry)

    assert "-Werror" not in args
    assert "-Werror=maybe-uninitialized" not in args
    assert "-std=c++17" in args
    assert "-Wno-stringop-overflow" in args
    assert args[-1] == "-Wno-unknown-warning-option"
    assert "g++" not in args and "-c" not in args and "Foo.cpp" not in args


def test_spawned_os_task_resolves_ports_through_virtual_override(flow_map_builder):
    """A driver spawns a read task in a mixin base (Os::Task), and its recv is
    reachable only through the concrete component's sendBuffer/getBuffer
    override - libclang sees only the abstract base at the call site."""
    flow = flow_map_builder("DriverTask.cpp")

    tasks = {
        task["name"]: set(task["ports"])
        for task in flow["components"]["RegTest::DriverTask"]["tasks"]
    }
    assert "recv" in tasks["readTask"]
    assert "allocate" in tasks["readTask"]


def test_detect_system_includes_prepends_clang_resource_dir(monkeypatch):
    # Clang's builtins must precede a GCC database's private headers, whose
    # intrinsics use __builtin_ia32_* that clang cannot compile.
    from fprime_topology_analysis import component_call_graph as ccg

    monkeypatch.setattr(ccg, "_clang_resource_include", lambda: "/opt/clang/include")

    flags = ccg.detect_system_includes()

    assert flags[:2] == ["-isystem", "/opt/clang/include"]


def test_detect_host_libclang_from_selected_xcode(monkeypatch, tmp_path):
    compiler = tmp_path / "Toolchain" / "usr" / "bin" / "clang"
    library = tmp_path / "Toolchain" / "usr" / "lib" / "libclang.dylib"
    library.parent.mkdir(parents=True)
    library.touch()
    monkeypatch.setattr("sys.platform", "darwin")
    def xcrun(*_args, **_kwargs):
        return SimpleNamespace(returncode=0, stdout=f"{compiler}\n", stderr="")

    monkeypatch.setattr("subprocess.run", xcrun)

    assert detect_host_libclang() == Path(library)


def test_parallel_parse_uses_at_most_one_worker_per_unit(monkeypatch, tmp_path):
    import json

    sources = []
    for index in range(3):
        source = tmp_path / f"Source{index}.cpp"
        source.write_text("")
        sources.append(source)
    database = tmp_path / "compile_commands.json"
    database.write_text(
        json.dumps(
            [
                {
                    "directory": str(tmp_path),
                    "file": str(source),
                    "arguments": ["c++", "-c", str(source)],
                }
                for source in sources
            ]
        )
    )
    extractor = CallGraphExtractor(
        database, system_includes=[], jobs=8
    )
    selected_workers = []

    def fake_parallel_results(units, workers):
        selected_workers.append(workers)
        for _ in units:
            yield _UnitResult({}, {}, {}, 1, [], set(), 0, [], set(), set())

    monkeypatch.setattr(extractor, "_parallel_results", fake_parallel_results)

    extractor.run()

    assert selected_workers == [3]
    assert extractor.parsed_files == 3


def test_flow_cache_reuses_unchanged_units_and_invalidates_dependencies(tmp_path):
    source = tmp_path / "Thing.cpp"
    header = tmp_path / "Thing.hpp"
    source.write_text('#include "Thing.hpp"\n')
    header.write_text("struct Thing {};\n")
    database = tmp_path / "compile_commands.json"
    database.write_text("[]")
    extractor = CallGraphExtractor(
        database,
        system_includes=[],
        jobs=1,
        unit_cache_dir=tmp_path / "cache" / "units",
    )
    args = ["-std=c++17"]
    method = MethodInfo("Thing", "run", ports={"out"})
    result = _UnitResult(
        {method.key: method},
        {"Thing": "Demo.Thing"},
        {},
        1,
        [],
        set(),
        0,
        [],
        set(),
        {str(source), str(header)},
    )

    extractor._write_cached_unit(source, args, result)
    cached = extractor._read_cached_unit(source, args)

    assert cached is not None
    assert cached.methods[method.key].ports == {"out"}

    extractor.dependencies = {str(source), str(header)}
    flow = {"version": 1, "components": {}}
    extractor._write_cached_flow(flow)
    assert extractor._read_cached_flow() == flow

    header.write_text("struct Thing { int changed; };\n")

    assert extractor._read_cached_unit(source, args) is None
    assert extractor._read_cached_flow() is None


def test_unit_cache_reuses_missing_generated_header_until_it_appears(tmp_path):
    source = tmp_path / "Thing.cpp"
    source.write_text('#include "ThingComponentAc.hpp"\n')
    database = tmp_path / "compile_commands.json"
    database.write_text("[]")
    extractor = CallGraphExtractor(
        database,
        system_includes=[],
        jobs=1,
        unit_cache_dir=tmp_path / "cache" / "units",
    )
    args = ["-I", str(tmp_path)]
    result = _UnitResult(
        {},
        {},
        {},
        0,
        [],
        set(),
        0,
        [str(source)],
        {"ThingComponentAc.hpp"},
        {str(source)},
    )

    extractor._write_cached_unit(source, args, result)

    assert extractor._read_cached_unit(source, args) is not None

    (tmp_path / "ThingComponentAc.hpp").write_text("// generated\n")

    assert extractor._read_cached_unit(source, args) is None


def test_libclang_darwin_attribute_cursor_kinds_are_supported(tmp_path):
    extractor = CallGraphExtractor(
        tmp_path / "compile_commands.json", system_includes=[]
    )

    cindex = extractor._load_clang()

    for value in range(420, 438):
        assert cindex.CursorKind.from_id(value).value == value
    assert cindex.CursorKind.from_id(437) == cindex.CursorKind.FLAG_ENUM


def test_handler_resolves_through_private_helpers(flow_map_builder):
    """gIn_handler reaches alphaOut through two levels of private helper"""
    flow_map = flow_map_builder("TestComponentBaseStub.cpp", "TestThing.cpp")
    handlers = handlers_of(flow_map, "Svc::TestThing")

    assert "alphaOut" in handlers["gIn"]["ports"]
    assert not handlers["gIn"]["opaque"]


def test_handler_resolves_generated_telemetry_helper(flow_map_builder):
    """A generated tlmWrite_* helper resolves to the telemetry output port"""
    flow_map = flow_map_builder("TestComponentBaseStub.cpp", "TestThing.cpp")
    handlers = handlers_of(flow_map, "Svc::TestThing")

    assert "tlmOut" in handlers["gIn"]["ports"]


def test_handler_excludes_ports_it_never_calls(flow_map_builder):
    """The whole point: a handler is not credited with unrelated output ports"""
    flow_map = flow_map_builder("TestComponentBaseStub.cpp", "TestThing.cpp")
    handlers = handlers_of(flow_map, "Svc::TestThing")

    assert "betaOut" not in handlers["gIn"]["ports"]
    assert handlers["sIn"]["ports"] == ["betaOut"]


def test_unconditional_ports_excludes_conditional_and_guarded(flow_map_builder):
    """Only a top-level port call is unconditional; a branch or isConnected is not"""
    flow_map = flow_map_builder("PortGuard.cpp")
    handler = handlers_of(flow_map, "RegTest::PortGuard")["gIn"]

    assert set(handler["ports"]) == {
        "alwaysOut",
        "maybeOut",
        "guardedOut",
        "assertedOut",
    }
    assert set(handler["unconditional_ports"]) == {"alwaysOut", "assertedOut"}
    # Only the if/?:-gating isConnected is a guard; the FW_ASSERT one is not.
    assert set(handler["guarded_ports"]) == {"guardedOut"}
    assert set(handler["asserted_connected_ports"]) == {"assertedOut"}


def test_read_through_non_const_accessor_is_not_a_write(flow_map_builder):
    """F''s const/non-const accessor overload: reading via a non-const getter is
    a read, not a write. Only a discarded mutation or a chained mutator writes -
    otherwise every getter looks like an unsynchronized writer and buries the
    fact that the real (guarded) writer is the only one."""
    handlers = handlers_of(flow_map_builder("FieldAccess.cpp"), "RegTest::FieldAccess")

    def touches(field_list):
        return any(member.endswith("::m_state") for member in field_list)

    write = handlers["writeIn"]
    read = handlers["readIn"]

    # reset() and get_inner().set_value() mutate; the reader only navigates.
    assert touches(write["fields_written"])
    assert touches(read["fields_read"])
    assert not touches(read["fields_written"])


def test_temporary_rhs_assignment_is_a_write(flow_map_builder):
    """An assignment whose RHS is a temporary (by-value return, ctor, braced-init)
    or an operator+= with a temporary RHS is wrapped by clang in ExprWithCleanups,
    so the operator='s parent is not a statement. The write must still count - the
    reference-returning operator= previously made these look read-only (a phantom
    read that hid the writer, so no race was flagged)."""
    handlers = handlers_of(
        flow_map_builder("TempRhsWrite.cpp"), "RegTest::TempRhsWrite"
    )
    written = handlers["schedIn"]["fields_written"]
    read = handlers["schedIn"]["fields_read"]

    def touches(field_list, suffix):
        return any(member.endswith(suffix) for member in field_list)

    assert touches(written, "::m_time")     # by-value call return
    assert touches(written, "::m_accum")    # constructor temporary
    assert touches(written, "::m_config")   # braced-init temporary
    assert touches(written, "::m_vec")      # operator+= with a temporary RHS
    # None may be left classified as a mere read.
    assert not touches(read, "::m_time")
    assert not touches(read, "::m_vec")


def test_reference_alias_and_array_element_writes_are_captured(flow_map_builder):
    """A member mutated only through a reference alias to one of its array
    elements (``U32 &c = m_arr[i]; ++c``), inside a helper, is now attributed to
    the calling handler as a write - the reference-alias write miss. So is a direct
    member-array-element store (``m_arr[i] = x``). The aliased member is a write,
    not left looking read-only (which is what hid the race)."""
    handlers = handlers_of(flow_map_builder("RaceAlias.cpp"), "RegTest::RaceAlias")
    written = handlers["dataIn"]["fields_written"]

    def touches(field_list, suffix):
        return any(member.endswith(suffix) for member in field_list)

    # Interprocedural: the write happens in getNextMsgSequenceCount, a helper.
    assert touches(written, "::m_sequenceCounters")  # reference alias to m_arr[i]
    assert touches(written, "::m_directCounts")       # direct m_arr[i] = x
    assert touches(written, "::m_framesProcessed")    # direct ++member (baseline)
    # The alias write must not leave the member classified as a mere read.
    assert not touches(handlers["dataIn"]["fields_read"], "::m_sequenceCounters")


def test_self_synchronized_struct_member_is_not_a_race_field(flow_map_builder):
    """A member whose type packages its own mutex - and any field of it - self-
    synchronizes on access, so it is excluded like an atomic; an ordinary field
    is still recorded."""
    handlers = handlers_of(flow_map_builder("SelfSyncField.cpp"), "RegTest::SelfSync")
    written = handlers["writeIn"]["fields_written"]

    assert any(member.endswith("::m_plain") for member in written)
    assert not any("m_guarded" in member or "value" in member for member in written)


def test_atomic_packaging_struct_member_is_not_a_race_field(flow_map_builder):
    """A member whose type packages an atomic (its mutable state is atomic, the
    rest set-once) self-synchronizes on access just like a mutex-packaging struct,
    so it is excluded from both reads and writes - the atomic-packaging-struct
    shape. The ordinary field is still recorded."""
    handlers = handlers_of(flow_map_builder("SelfSyncField.cpp"), "RegTest::SelfSync")
    touched = handlers["writeIn"]["fields_written"] + handlers["writeIn"]["fields_read"]

    assert any(member.endswith("::m_plain") for member in touched)
    assert not any("m_atomicPacked" in member for member in touched)


def test_internal_interface_dispatch_is_recorded(flow_map_builder):
    """A sync handler that hands work to its own internal queued port
    (<port>_internalInterfaceInvoke) records that dispatch, so the analyzer can
    treat it as a trampoline onto the own thread instead of a second writer."""
    handlers = handlers_of(flow_map_builder("Trampoline.cpp"), "RegTest::Trampoline")

    assert handlers["cycleIn"]["internal_dispatches"] == ["cycleInInternal"]
    # Both the sync and the queued path run the same body, so both reach out.
    assert "out" in handlers["cycleIn"]["ports"]
    assert "out" in handlers["cycleInInternal"]["ports"]


def test_queue_pump_handler_is_detected(flow_map_builder):
    """A handler that drains the queue (doDispatch), even through a helper, is
    flagged pumps_queue - that is how a queued component's async handlers get a
    thread. A plain async handler that does not pump is not flagged."""
    handlers = handlers_of(flow_map_builder("QueuePump.cpp"), "RegTest::QueuePump")

    assert handlers["schedIn"]["pumps_queue"] is True
    assert handlers["dataIn"]["pumps_queue"] is False


def test_this_lock_is_the_guarded_mutex(flow_map_builder):
    """this->lock()/this->unLock() take the guarded-port mutex, so a handler that
    uses them holds <guarded> - the identity a guarded reader also holds, which is
    why a double-buffered member clears by construction (the swap under this->lock() and
    the guarded read share the guarded mutex)."""
    handlers = handlers_of(flow_map_builder("ThisLock.cpp"), "RegTest::Locker")

    assert "<guarded>" in handlers["commitIn"]["held_locks"]


def test_scopelock_holds_only_over_its_block(flow_map_builder):
    """An Os::ScopeLock holds its mutex for the extent of its block only: a port
    called inside is in the lock's scoped_ports, one called before it is not -
    the out-call-moved-outside-the-lock pattern (to avoid a cycle)."""
    handlers = handlers_of(flow_map_builder("ThisLock.cpp"), "RegTest::Locker")

    scoped = handlers["scopedIn"]["scoped_ports"]
    assert scoped == {"mutex:RegTest::Locker::m_mutex": ["inLock"]}
    assert "outLock" not in scoped.get("mutex:RegTest::Locker::m_mutex", [])


def test_command_handlers_are_keyed_separately(flow_map_builder):
    """Command handlers are keyed cmd:<MNEMONIC>, since kind is per command"""
    flow_map = flow_map_builder("TestComponentBaseStub.cpp", "TestThing.cpp")
    handlers = handlers_of(flow_map, "Svc::TestThing")

    assert "cmd:NOOP" in handlers
    assert handlers["cmd:NOOP"]["ports"] == ["eventOut"]


def test_command_argument_assert_is_tainted(flow_map_builder):
    """(e) A FW_ASSERT on a command argument is recorded with the argument it
    depends on, resolved from the AST (not the trailing printf-style value)."""
    handlers = handlers_of(flow_map_builder("AssertTaint.cpp"), "RegTest::AssertTaint")

    cmd = handlers["cmd:RESET_MONITOR"]["input_asserts"]
    assert len(cmd) == 1
    assert cmd[0]["cond"] == "monitorId < m_limit"
    assert cmd[0]["params"] == ["monitorId"]
    assert cmd[0]["source"] == "input"  # analyzer upgrades a cmd entry to SOURCE_CMD
    assert cmd[0]["line"] > 0


def test_buffer_metadata_accessor_assert_is_not_tainted(flow_map_builder):
    """(a) getData()/getSize() return FSW-set metadata (the buffer's own pointer
    and length), not the attacker-controlled payload, so an assert on them is not
    input taint - the BufferManager/LinuxUartDriver/SpacePacketFramer FPs. This is
    the decl/type distinction a source-token matcher cannot make."""
    handlers = handlers_of(flow_map_builder("AssertTaint.cpp"), "RegTest::AssertTaint")

    assert handlers["dataIn"]["input_asserts"] == []


def test_buffer_payload_read_assert_is_bytestream_tainted(flow_map_builder):
    """(b) Indexing getData() dereferences the payload bytes, and deserialize
    reads bytes into a local; both are attacker-controlled byte-stream taint."""
    handlers = handlers_of(flow_map_builder("AssertTaint.cpp"), "RegTest::AssertTaint")

    frame = handlers["frameIn"]["input_asserts"]
    conds = {a["cond"]: a for a in frame}
    assert set(conds) == {"frame.getData()[0] == START_BYTE", "header > 0"}
    assert all(a["source"] == "bytestream" for a in frame)
    # getData()'s own parentheses and the [0] index must not truncate the cond,
    # and the deserialize out-parameter local (header) inherits the payload taint.
    assert conds["header > 0"]["params"] == ["frame"]


def test_field_sharing_a_parameter_name_is_not_tainted(flow_map_builder):
    """(c) Slot::index shares the command argument name `index`, but the assert
    reads the field through a local subscript (prioIndex) - different cursors from
    the parameter, so decl-based taint records nothing (a field/parameter name collision)."""
    handlers = handlers_of(flow_map_builder("AssertTaint.cpp"), "RegTest::AssertTaint")

    assert handlers["cmd:PRIORITIZE"]["input_asserts"] == []


def test_paramget_derived_assert_is_param_tainted(flow_map_builder):
    """(d) A value read from paramGet_<NAME>, directly and through a local, is a
    resolvable parameter read - tagged SOURCE_PARAM, naming the parameter."""
    handlers = handlers_of(flow_map_builder("AssertTaint.cpp"), "RegTest::AssertTaint")

    config = handlers["configIn"]["input_asserts"]
    assert {a["source"] for a in config} == {"param"}
    assert {p for a in config for p in a["params"]} == {"GAIN", "LIMIT"}


def test_constant_and_framework_asserts_are_not_flagged(flow_map_builder):
    """An assert on a member/constant, or on a framework arg (portNum, the
    topology port index), is not external-input taint and is not recorded."""
    handlers = handlers_of(flow_map_builder("AssertTaint.cpp"), "RegTest::AssertTaint")

    assert handlers["schedIn"]["input_asserts"] == []


def test_interface_dispatch_rolls_up_bytestream_assert(flow_map_builder):
    """A handler calling an interface pointer (m_detector->detect) reaches the
    concrete override in a class with no ComponentBase, and the FW_ASSERT deep in
    that override's helper (validateCrc) rolls up to the handler as a byte-stream
    input assert - because a byte-stream buffer (CircularBuffer) was handed down
    the call chain. A cross-component interface-dispatch roll-up miss."""
    handlers = handlers_of(flow_map_builder("FrameSink.cpp"), "RegTest::FrameSink")

    conds = {a["cond"] for a in handlers["dataIn"]["input_asserts"]}
    # frameSize >= MIN_FRAME (validateCrc, reached via detect override + buffer arg)
    assert any("frameSize >= MIN_FRAME" in cond for cond in conds)


def test_scalar_arg_helper_assert_does_not_roll_up(flow_map_builder):
    """A helper reached only through a scalar argument (nextSeq(msgId), the FSW-set
    message-id shape) is NOT byte-stream activated, so its bound-check
    assert must not roll up to the handler as a byte-stream false positive."""
    handlers = handlers_of(flow_map_builder("FrameSink.cpp"), "RegTest::FrameSink")

    conds = {a["cond"] for a in handlers["dataIn"]["input_asserts"]}
    assert not any("msgId < SEQ_SIZE" in cond for cond in conds)


def test_telemetry_writes_and_events_emitted_are_captured(flow_map_builder):
    """A handler records the telemetry channels it writes and the events it emits
    by name, unioned across the call closure (a channel written only in a helper
    still counts). The severity is matched against the known set, so a WARNING_HI
    event is named "Fired", not "HI_Fired" - the name the dead-event check
    compares against the FPP declaration."""
    handlers = handlers_of(
        flow_map_builder("DeadTelemetry.cpp"), "RegTest::DeadTelemetry"
    )
    update = handlers["updateIn"]

    assert set(update["tlm_writes"]) == {"Alive", "ViaHelper"}
    assert "Dead" not in update["tlm_writes"]
    assert set(update["events_emitted"]) == {"Fired"}
    assert "NeverFires" not in update["events_emitted"]


def test_delegate_emit_is_attributed_to_declaring_component(flow_map_builder):
    """A channel/event emitted only through a delegate class's component
    back-pointer (DeadHelper::report -> parent->tlmWrite_ViaDelegate /
    parent->log_WARNING_LO_DelegateEvent) is credited to the DECLARING component
    (resolved from the helper's semantic_parent), not the unowned lexical class -
    so the whole-component aggregate does NOT report it dead. This is the
    CfdpManager/TransactionRx misattribution the audit found."""
    flow_map = flow_map_builder("DeadTelemetry.cpp")
    component = flow_map["components"]["RegTest::DeadTelemetry"]

    # The whole-component aggregate credits the declaring component, even though
    # the emit's lexical class (DeadHelper) is owned by no component.
    assert "ViaDelegate" in component["tlm_writes"]
    assert "DelegateEvent" in component["events_emitted"]
    # And the direct/lifecycle/helper emits are still present (not regressed).
    assert {"Alive", "ViaHelper", "FromLifecycle", "ViaDelegate"} <= set(
        component["tlm_writes"]
    )
    assert {"Fired", "LifecycleEvent", "DelegateEvent"} <= set(
        component["events_emitted"]
    )
    # The delegate class itself is not a component in the flow map.
    assert "RegTest::DeadHelper" not in flow_map["components"]


def test_looped_ports_distinguishes_loop_from_single_index(flow_map_builder):
    """An output array invoked in a loop is recorded in looped_ports (every wired
    index fires); one invoked with a single computed index is not (only one
    fires). The queue-fanout check sizes an array's fan-out from this."""
    handlers = handlers_of(
        flow_map_builder("QueueFanoutArray.cpp"), "RegTest::Router"
    )

    assert handlers["allIn"]["looped_ports"] == ["route"]
    assert handlers["oneIn"]["looped_ports"] == []
    # Both still invoke the port; only the loop marks it as full-width fan-out.
    assert "route" in handlers["allIn"]["ports"]
    assert "route" in handlers["oneIn"]["ports"]


def test_dynamic_allocation_sites_and_kinds_are_captured(flow_map_builder):
    """Each allocation form is recorded per handler with its kind and site. A
    heap `new` inside a private helper rolls up to the handler that calls it (the
    call closure), so the handler carries the site even with no `new` of its own."""
    handlers = handlers_of(flow_map_builder("DynamicAlloc.cpp"), "RegTest::DynamicAlloc")

    def kinds(entry):
        return sorted(a["kind"] for a in handlers[entry]["allocations"])

    new_sites = handlers["newIn"]["allocations"]
    assert [a["kind"] for a in new_sites] == ["new"]
    # The site names the method it physically lives in (the helper), not the
    # handler - so the report points at the actual `new`.
    assert new_sites[0]["method"] == "allocThing"
    assert new_sites[0]["line"] > 0
    assert kinds("newArrayIn") == ["new[]"]
    assert kinds("deleteIn") == ["delete", "delete[]"]
    assert kinds("mallocIn") == ["free", "malloc"]
    assert kinds("makeIn") == ["make_shared", "make_unique"]


def test_placement_new_and_clean_handler_are_not_allocation_sites(flow_map_builder):
    """Placement-new (`new (buf) T`) is in-place construction in caller storage,
    not a heap allocation, so it is never recorded; a handler that allocates
    nothing stays empty."""
    handlers = handlers_of(flow_map_builder("DynamicAlloc.cpp"), "RegTest::DynamicAlloc")

    assert handlers["placementIn"]["allocations"] == []
    assert handlers["cleanIn"]["allocations"] == []


def test_constructor_allocation_is_in_aggregate_not_a_handler(flow_map_builder):
    """A constructor's `new` is in the whole-component aggregate (the universe of
    sites), but - reached from no handler - it appears in no handler's closure, so
    the check can classify it construction/init-only."""
    component = flow_map_builder("DynamicAlloc.cpp")["components"]["RegTest::DynamicAlloc"]

    ctor_sites = [a for a in component["allocations"] if a["method"] == "DynamicAlloc"]
    assert [a["kind"] for a in ctor_sites] == ["new"]
    for record in component["handlers"].values():
        assert all(a["method"] != "DynamicAlloc" for a in record["allocations"])


def test_component_aggregate_includes_writes_from_non_handler_methods(flow_map_builder):
    """Telemetry/events emitted from a lifecycle hook (parametersLoaded) reach no
    port handler, so they must show up in the component-level aggregate the
    dead-telemetry check uses - otherwise a live channel would be called dead.
    The declared-but-never-written channel/event stay out of the aggregate."""
    component = flow_map_builder("DeadTelemetry.cpp")["components"][
        "RegTest::DeadTelemetry"
    ]

    # ViaPointer is written only through a member-function-pointer table
    # (&...::tlmWrite_ViaPointer), the Svc::SystemResources per-core pattern:
    # taking the address of the writer counts as populating the channel.
    # ViaDelegate / DelegateEvent are emitted only through a delegate class's
    # component back-pointer, credited to the declaring component (see
    # test_delegate_emit_is_attributed_to_declaring_component).
    assert set(component["tlm_writes"]) == {
        "Alive",
        "ViaHelper",
        "FromLifecycle",
        "ViaPointer",
        "ViaDelegate",
    }
    assert set(component["events_emitted"]) == {
        "Fired",
        "LifecycleEvent",
        "DelegateEvent",
    }
    assert "Dead" not in component["tlm_writes"]
    assert "NeverFires" not in component["events_emitted"]


# ----------------------------------------------------------------------
# The shared flow engine
# ----------------------------------------------------------------------


def test_flow_map_narrows_outputs(flow_map_builder):
    flow = PortFlowMap(flow_map_builder("TestComponentBaseStub.cpp", "TestThing.cpp"))
    declared = ["alphaOut", "betaOut", "tlmOut", "eventOut"]

    assert set(flow.outputs_for("Svc.TestThing", "gIn", declared)) == {
        "alphaOut",
        "tlmOut",
    }
    assert flow.is_precise("Svc.TestThing", "gIn")


def test_unknown_handler_fails_in_strict_mode(flow_map_builder):
    """An unmapped handler is an error, not a silent over-approximation"""
    flow = PortFlowMap(flow_map_builder("TestComponentBaseStub.cpp", "TestThing.cpp"))
    declared = ["alphaOut", "betaOut"]

    with pytest.raises(UnresolvedFlowError):
        flow.outputs_for("Svc.TestThing", "notAHandler", declared)
    with pytest.raises(UnresolvedFlowError):
        flow.outputs_for("Svc.NotAComponent", "gIn", declared)
    assert not flow.is_precise("Svc.TestThing", "notAHandler")


def test_unknown_handler_widens_in_permissive_mode(flow_map_builder):
    """Permissive mode widens unresolved handlers to every output port."""
    flow = PortFlowMap.permissive(
        flow_map_builder("TestComponentBaseStub.cpp", "TestThing.cpp")
    )
    declared = ["alphaOut", "betaOut"]

    assert flow.outputs_for("Svc.TestThing", "notAHandler", declared) == declared
    assert flow.outputs_for("Svc.NotAComponent", "gIn", declared) == declared


def test_unresolved_reason_is_actionable(flow_map_builder):
    """The failure names why, so the user knows what to fix"""
    flow = PortFlowMap(flow_map_builder("TestComponentBaseStub.cpp", "TestThing.cpp"))

    with pytest.raises(UnresolvedFlowError) as excinfo:
        flow.outputs_for("Svc.NotAComponent", "gIn", ["a"])
    assert "compile_commands" in excinfo.value.reason


def test_empty_flow_map_fails_in_strict_mode():
    """Running with no flow map at all is a hard error"""
    flow = PortFlowMap.empty()

    assert flow.is_empty
    with pytest.raises(UnresolvedFlowError) as excinfo:
        flow.outputs_for("Any.Component", "anyHandler", ["a", "b"])
    assert "no flow map" in excinfo.value.reason.lower()


def test_empty_permissive_flow_map_is_conservative():
    flow = PortFlowMap.permissive()
    declared = ["a", "b", "c"]

    assert flow.is_empty
    assert flow.outputs_for("Any.Component", "anyHandler", declared) == declared


def test_flow_map_cannot_invent_undeclared_ports(flow_map_builder):
    """A stale flow map must not add ports the topology does not declare"""
    flow = PortFlowMap(flow_map_builder("TestComponentBaseStub.cpp", "TestThing.cpp"))

    # alphaOut is resolved by the extractor but absent from the declared list
    assert flow.outputs_for("Svc.TestThing", "gIn", ["tlmOut"]) == ["tlmOut"]


def test_rejects_unsupported_version(tmp_path):
    import json

    path = tmp_path / "flow.json"
    path.write_text(json.dumps({"version": 99, "components": {}}))

    with pytest.raises(ValueError, match="Unsupported flow map version"):
        PortFlowMap.load(path)
