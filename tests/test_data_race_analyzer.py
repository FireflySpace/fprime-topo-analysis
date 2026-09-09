"""Tests for the data-race triage tool's grouping and filtering."""

from types import SimpleNamespace

from fprime_topology_analysis import data_race_analyzer as dra
from fprime_topology_analysis.checks import DUAL_WRITER, TORN_READ, Finding
from fprime_topology_analysis.topology_graph import Severity


def _graph(instance_types):
    return SimpleNamespace(
        instances={
            name: SimpleNamespace(component_name=type_name)
            for name, type_name in instance_types.items()
        }
    )


def _finding(subject, kind, severity):
    return Finding("data-race", severity, subject, f"{subject} races", ["ev"], kind)


def test_collapses_same_member_across_instances_of_one_type():
    graph = _graph(
        {"widget1": "T.Widget", "widget2": "T.Widget", "other": "T.Other"}
    )
    findings = [
        _finding("widget1.m_level", DUAL_WRITER, Severity.WARNING),
        _finding("widget2.m_level", DUAL_WRITER, Severity.WARNING),
        _finding("other.m_x", DUAL_WRITER, Severity.WARNING),
    ]

    report = dra.format_report(findings, {DUAL_WRITER, TORN_READ}, graph)

    # The two instances become one entry named by type, listing both.
    assert report.count("T.Widget::m_level") == 1
    assert "2 instance(s)" in report
    assert "widget1" in report and "widget2" in report
    # A different component type is a separate entry.
    assert "T.Other::m_x" in report


def test_per_instance_shows_each_instance():
    graph = _graph({"widget1": "T.Widget", "widget2": "T.Widget"})
    findings = [
        _finding("widget1.m_level", DUAL_WRITER, Severity.WARNING),
        _finding("widget2.m_level", DUAL_WRITER, Severity.WARNING),
    ]

    report = dra.format_report(findings, {DUAL_WRITER}, graph, per_instance=True)

    assert "widget1.m_level" in report
    assert "widget2.m_level" in report


def test_kind_selection_hides_the_other_bucket():
    graph = _graph({"a": "T.A"})
    findings = [
        _finding("a.m_w", DUAL_WRITER, Severity.WARNING),
        _finding("a.m_r", TORN_READ, Severity.INFO),
    ]

    report = dra.format_report(findings, {DUAL_WRITER}, graph)

    assert "m_w" in report  # the selected kind renders
    assert "m_r" not in report  # the torn-read entry is not rendered
    # ...but the summary still counts the hidden kind.
    summary = report.split("dual-writer  -")[0]
    assert "torn-read" in summary
    assert "1 pattern(s) across 1 instance(s)" in summary
