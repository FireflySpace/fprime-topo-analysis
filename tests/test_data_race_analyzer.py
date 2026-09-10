"""Tests for the data-race triage tool's grouping, collapsing and call chains."""

from types import SimpleNamespace

from fprime_topology_analysis import data_race_analyzer as dra
from fprime_topology_analysis.checks import Finding, MemberAccess
from fprime_topology_analysis.topology_graph import Severity, SyncKind


def _graph(instance_types):
    return SimpleNamespace(
        instances={
            name: SimpleNamespace(component_name=type_name)
            for name, type_name in instance_types.items()
        }
    )


def _finding(subject):
    return Finding(
        "data-race", Severity.WARNING, subject, f"{subject} races", ["ev"]
    )


def test_collapses_same_member_across_instances_of_one_type():
    graph = _graph(
        {"widget1": "T.Widget", "widget2": "T.Widget", "other": "T.Other"}
    )
    findings = [
        _finding("widget1.m_level"),
        _finding("widget2.m_level"),
        _finding("other.m_x"),
    ]

    report = dra.format_report(findings, graph, races={})

    # Each component type is its own section; the two Widget instances collapse
    # into one m_level entry that lists both.
    assert "\nT.Widget\n" in report
    assert "\nT.Other\n" in report
    assert report.count("[WARNING] m_level") == 1  # collapsed to one entry
    assert "2 instances" in report
    assert "widget1" in report and "widget2" in report


def test_per_instance_shows_each_instance():
    graph = _graph({"widget1": "T.Widget", "widget2": "T.Widget"})
    findings = [_finding("widget1.m_level"), _finding("widget2.m_level")]

    report = dra.format_report(findings, graph, per_instance=True, races={})

    assert "widget1.m_level" in report
    assert "widget2.m_level" in report


def test_no_findings_reports_clean():
    report = dra.format_report([], _graph({"a": "T.A"}), races={})
    assert "No data races." in report


def test_who_accesses_lists_writers_and_readers():
    graph = _graph({"a": "T.A"})
    access = {
        "a.m_v": (
            "a",
            [
                MemberAccess("dataIn", SyncKind.SYNC, frozenset({"<thread:x>"}), True, port="dataIn"),
                MemberAccess("peek", SyncKind.SYNC, frozenset({"<thread:y>"}), False, port="peek"),
            ],
        )
    }
    report = dra.format_report([_finding("a.m_v")], graph, races=access)

    assert "writers:" in report and "readers:" in report
    assert "dataIn [sync] - x" in report
    assert "peek [sync] - y" in report


def test_call_chains_trace_each_thread_to_the_accessor():
    graph = _graph({"a": "T.A"})
    graph.origin_call_path = lambda thread, entry: (
        ["src.out [origin]", f"src.out -> {entry} [sync]"]
        if thread == "<thread:x>"
        else None
    )
    access = {
        "a.m_v": (
            "a",
            [MemberAccess("dataIn", SyncKind.SYNC, frozenset({"<thread:x>"}), True, port="dataIn")],
        )
    }

    report = dra.format_report(
        [_finding("a.m_v")], graph, call_chains=True, races=access
    )

    assert "reached by x:" in report
    assert "src.out -> a.dataIn [sync]" in report
