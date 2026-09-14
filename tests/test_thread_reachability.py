"""Tests for per-thread reachability analysis."""

import argparse
from pathlib import Path

from fprime_topology_analysis import cli
from fprime_topology_analysis import thread_reachability as tr

TOPOLOGIES = Path(__file__).parent / "topologies"


def test_thread_origin_resolves_from_instance_name(graph_builder):
    graph = graph_builder("thread_reach")
    assert tr._origins_for(graph, "TR.drv") == ["<thread:TR.drv>"]
    # A passive component has no thread of its own.
    assert tr._origins_for(graph, "TR.guardA") == []


def test_bare_instance_name_falls_back_to_qualified(graph_builder):
    graph = graph_builder("thread_reach")
    # The bare last segment resolves via the fallback when a qualified name isn't
    # given - a driver task thread is named <thread:top.udpDrv1:readTask> but the
    # user types "udpDrv1".
    assert tr._origins_for(graph, "drv") == ["<thread:TR.drv>"]
    # An exact qualified name still wins; the fallback never shadows it.
    assert tr._origins_for(graph, "TR.drv") == ["<thread:TR.drv>"]
    # A passive component has no thread even by its bare name.
    assert tr._origins_for(graph, "guardA") == []


def test_thread_reaches_ports_and_acquires_nested_mutexes(graph_builder):
    graph = graph_builder("thread_reach")
    result = tr.analyze_thread(graph, ["<thread:TR.drv>"])

    # The driver thread wakes on its own async port.
    assert any("TR.drv.wake" in e for e in result["entries"])

    # It calls into both guarded components.
    reached = {inst: {p for p, _ in ports} for inst, ports in result["reaches"].items()}
    assert "gIn" in reached.get("TR.guardA", set())
    assert "gIn" in reached.get("TR.guardB", set())

    # And it takes both guarded-port mutexes, guardB nested inside guardA.
    assert set(result["mutexes"]) == {"TR.guardA", "TR.guardB"}
    assert result["mutexes"]["TR.guardA"]["depth"] == 0
    assert result["mutexes"]["TR.guardB"]["depth"] == 1


def test_list_threads_includes_the_driver(graph_builder):
    graph = graph_builder("thread_reach")
    threads = sorted(tr._thread_label(o) for o in tr._all_thread_origins(graph))
    assert "TR.drv" in threads


def test_report_renders_sections(graph_builder):
    graph = graph_builder("thread_reach")
    report = tr.format_report(tr.analyze_thread(graph, ["<thread:TR.drv>"]))
    assert "Thread reachability: TR.drv" in report
    assert "Calls into" in report
    assert "Guarded mutexes acquired" in report
    assert "<thread:" not in report


def test_thread_completer_scans_fpp_for_active_instances():
    args = argparse.Namespace(path=TOPOLOGIES)
    completions = cli.complete_thread(prefix="TR", parsed_args=args)
    # The active driver is offered, fully qualified; the passive components are not.
    assert "TR.drv" in completions
    assert "TR.guardA" not in completions
    assert "TR.guardB" not in completions
