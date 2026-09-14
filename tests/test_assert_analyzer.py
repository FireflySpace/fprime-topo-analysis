"""Tests for the input-tainted assert analyzer's classification and report."""

from types import SimpleNamespace

from fprime_topology_analysis import assert_analyzer as aa
from fprime_topology_analysis.topology_graph import Severity


def _graph(instance_types):
    return SimpleNamespace(
        instances={
            name: SimpleNamespace(component_name=type_name)
            for name, type_name in instance_types.items()
        }
    )


def _finding(instance, component, source, severity, **kw):
    return aa.AssertFinding(
        instance=instance,
        component=component,
        handler=kw.get("handler", "cmd:RESET"),
        port=kw.get("port", "cmdIn"),
        file=kw.get("file", "C/Foo.cpp"),
        line=kw.get("line", 42),
        cond=kw.get("cond", "monitorId < m_limit"),
        source=source,
        severity=severity,
        reaching=kw.get("reaching", []),
        external=kw.get("external", []),
        params=kw.get("params", ["monitorId"]),
    )


# ----------------------------------------------------------------------
# Classification (pure functions, no graph)
# ----------------------------------------------------------------------


def test_external_facing_hints_match_ingress_but_not_rate_group_driver():
    assert aa.is_external_facing("top.commStub", "Svc.ComStub")
    assert aa.is_external_facing("top.uartDrv", "Drv.LinuxUartDriver")
    assert aa.is_external_facing("top.deframer", "Svc.FrameAccumulator")
    # A rate-group driver is not external ingress, despite ending in "Driver".
    assert not aa.is_external_facing("top.rateGroupDriver", "Svc.RateGroupDriver")


def test_resolved_bytestream_source_is_classified_bytestream():
    # The extractor resolved a buffer payload read on this handler.
    info = SimpleNamespace(port_types={"dataIn": "Fw.BufferSend"})
    assert aa.classify_source(info, "dataIn", "dataIn", "bytestream") == aa.SOURCE_BYTESTREAM


def test_resolved_param_source_is_classified_param():
    # A paramGet_<NAME>-derived assert - the source classify never returned before.
    info = SimpleNamespace(port_types={"configIn": "Fw.PrmGet"})
    assert aa.classify_source(info, "configIn", "configIn", "param") == aa.SOURCE_PARAM


def test_generic_input_on_buffer_port_falls_back_to_bytestream():
    # A plain tainted value (source "input") arriving on a buffer-typed port is
    # still byte-stream reachable.
    info = SimpleNamespace(port_types={"dataIn": "Fw.BufferSend"})
    assert aa.classify_source(info, "dataIn", "dataIn", "input") == aa.SOURCE_BYTESTREAM


def test_command_entry_is_classified_cmd_regardless_of_resolved_source():
    info = SimpleNamespace(port_types={"cmdIn": "Fw.Cmd"})
    assert aa.classify_source(info, "cmdIn", "cmd:RESET_MONITOR", "input") == aa.SOURCE_CMD


def test_severity_ranks_unauthenticated_byte_stream_highest():
    # Reachable from an external driver: an unauthenticated reboot -> error.
    assert aa.severity_for(aa.SOURCE_BYTESTREAM, ["commStub"]) == Severity.ERROR
    # Buffer input with no identified external producer -> warning.
    assert aa.severity_for(aa.SOURCE_BYTESTREAM, []) == Severity.WARNING
    # A command needs an authenticated link -> warning.
    assert aa.severity_for(aa.SOURCE_CMD, ["commStub"]) == Severity.WARNING
    # A purely internal generic input is informational.
    assert aa.severity_for(aa.SOURCE_INPUT, []) == Severity.INFO


# ----------------------------------------------------------------------
# Report grouping and ranking
# ----------------------------------------------------------------------


def test_collapses_same_assert_across_instances_of_one_type():
    graph = _graph(
        {"fd1": "M.FaultDetector", "fd2": "M.FaultDetector", "other": "M.Other"}
    )
    findings = [
        _finding("fd1", "M.FaultDetector", aa.SOURCE_CMD, Severity.WARNING),
        _finding("fd2", "M.FaultDetector", aa.SOURCE_CMD, Severity.WARNING),
        _finding(
            "other", "M.Other", aa.SOURCE_INPUT, Severity.INFO, handler="dataIn"
        ),
    ]

    report = aa.format_report(findings, graph)

    assert "\nM.FaultDetector\n" in report
    assert "\nM.Other\n" in report
    # The two FaultDetector instances collapse into one entry listing both.
    assert report.count("[WARNING] FTA-30102  cmd:RESET") == 1
    assert "2 instances" in report
    assert "fd1" in report and "fd2" in report


def test_per_instance_shows_each_instance():
    graph = _graph({"fd1": "M.FaultDetector", "fd2": "M.FaultDetector"})
    findings = [
        _finding("fd1", "M.FaultDetector", aa.SOURCE_CMD, Severity.WARNING),
        _finding("fd2", "M.FaultDetector", aa.SOURCE_CMD, Severity.WARNING),
    ]

    report = aa.format_report(findings, graph, per_instance=True)

    assert "(fd1)" in report
    assert "(fd2)" in report


def test_byte_stream_error_is_ranked_before_command_warning():
    graph = _graph({"dfr": "M.Deframer", "proc": "M.Processor"})
    byte_stream = _finding(
        "dfr",
        "M.Deframer",
        aa.SOURCE_BYTESTREAM,
        Severity.ERROR,
        handler="dataIn",
        cond="frameSize <= buf.getSize()",
        external=["commStub"],
        params=["recvBuffer"],
    )
    command = _finding(
        "proc", "M.Processor", aa.SOURCE_CMD, Severity.WARNING, handler="cmd:RUN"
    )

    report = aa.format_report([command, byte_stream], graph)

    # The unauthenticated byte-stream error must appear before the command
    # warning, and the source line (foregrounded) names the external producer.
    assert report.index("[ERROR] FTA-30101  dataIn") < report.index(
        "[WARNING] FTA-30102  cmd:RUN"
    )
    assert "source: ByteStream (unauth)  via commStub" in report
    assert "source: command (authenticated)" in report


def test_taint_and_source_and_location_are_shown():
    graph = _graph({"fd": "M.FaultDetector"})
    finding = _finding(
        "fd",
        "M.FaultDetector",
        aa.SOURCE_CMD,
        Severity.WARNING,
        cond="monitorId < NUM",
        params=["monitorId"],
        reaching=["dispatcher"],
    )

    report = aa.format_report([finding], graph)

    # The taint source is foregrounded via the rule code and label; the
    # condition is wrapped so it reads as an assert.
    assert "FTA-30102" in report and "assert via command" in report
    assert "FW_ASSERT(monitorId < NUM)  C/Foo.cpp:42" in report
    assert "command argument monitorId" in report
    assert "reachable from: dispatcher" in report


def test_no_findings_reports_clean():
    report = aa.format_report([], _graph({"a": "M.A"}))
    assert "No input-tainted asserts reachable from external input." in report


# ----------------------------------------------------------------------
# End-to-end: real FPP topology + real C++ flow map (the five taint cases)
# ----------------------------------------------------------------------


def test_analyze_classifies_each_taint_source_end_to_end(graph_builder, flow_map_builder):
    """analyze() joins the topology to the decl/type-based C++ taint. Each handler
    is a distinct case: (a) buffer metadata accessor -> not tainted; (b) buffer
    payload read -> byte-stream; (c) field sharing a param name -> not tainted;
    (d) paramGet value -> param; (e) command arg -> cmd."""
    from fprime_topology_analysis.port_flow import PortFlowMap

    flow = PortFlowMap.permissive(flow_map_builder("AssertTaint.cpp"))
    graph = graph_builder("assert_taint", flow)

    by_handler: dict = {}
    for finding in aa.analyze(graph):
        by_handler.setdefault(finding.handler, set()).add(finding.source)

    # (e) command argument -> cmd; (b) payload read -> byte-stream; (d) param
    assert by_handler.get("cmd:RESET_MONITOR") == {aa.SOURCE_CMD}
    assert by_handler.get("frameIn") == {aa.SOURCE_BYTESTREAM}
    assert by_handler.get("configIn") == {aa.SOURCE_PARAM}
    # (a) metadata accessor, (c) name collision, and the framework assert: none.
    assert "dataIn" not in by_handler
    assert "cmd:PRIORITIZE" not in by_handler
    assert "schedIn" not in by_handler
