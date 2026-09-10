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


def test_byte_stream_port_type_is_classified_bytestream():
    info = SimpleNamespace(port_types={"dataIn": "Fw.BufferSend"})
    assert aa.classify_source(info, "dataIn", "dataIn") == aa.SOURCE_BYTESTREAM


def test_command_entry_is_classified_cmd_regardless_of_port_type():
    info = SimpleNamespace(port_types={"cmdIn": "Fw.Cmd"})
    assert aa.classify_source(info, "cmdIn", "cmd:RESET_MONITOR") == aa.SOURCE_CMD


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
    assert report.count("[WARNING] cmd:RESET") == 1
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
    graph = _graph({"slip": "M.SLIPDeframer", "thr": "M.ThrusterProcessor"})
    byte_stream = _finding(
        "slip",
        "M.SLIPDeframer",
        aa.SOURCE_BYTESTREAM,
        Severity.ERROR,
        handler="dataIn",
        cond="frameSize <= buf.getSize()",
        external=["commStub"],
        params=["recvBuffer"],
    )
    command = _finding(
        "thr", "M.ThrusterProcessor", aa.SOURCE_CMD, Severity.WARNING, handler="cmd:FIRE"
    )

    report = aa.format_report([command, byte_stream], graph)

    # The unauthenticated byte-stream error must appear before the command
    # warning, and the exposure line names the external producer.
    assert report.index("[ERROR] dataIn") < report.index("[WARNING] cmd:FIRE")
    assert "unauthenticated byte stream via commStub" in report
    assert "authenticated command" in report


def test_taint_and_source_and_location_are_shown():
    graph = _graph({"fd": "M.FaultDetector"})
    finding = _finding(
        "fd",
        "M.FaultDetector",
        aa.SOURCE_CMD,
        Severity.WARNING,
        cond="monitorId < NUM",
        params=["monitorId"],
        reaching=["cmdDisp"],
    )

    report = aa.format_report([finding], graph)

    assert "(cmd)" in report
    assert "monitorId < NUM   (C/Foo.cpp:42)" in report
    assert "command argument monitorId" in report
    assert "reachable from: cmdDisp" in report


def test_no_findings_reports_clean():
    report = aa.format_report([], _graph({"a": "M.A"}))
    assert "No input-tainted asserts reachable from external input." in report
