"""Tests for the unified fprime-lint CLI: dispatch, aggregate merge, and gates.

The routing and aggregate plumbing are exercised with injected fakes (a stub
graph, stubbed check/adapter producers) so no FPP or libclang tool chain is
needed - the same discipline as test_data_race_analyzer.py and test_checks.py.
"""

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from fprime_topology_analysis import (
    assert_analyzer,
    async_queue_analyzer,
    data_race_analyzer,
    fprime_lint,
    guarded_port_analyzer,
    topology_checks,
)
from fprime_topology_analysis.checks import Finding
from fprime_topology_analysis.topology_graph import Severity


# ----------------------------------------------------------------------
# Subcommand dispatch
# ----------------------------------------------------------------------


@pytest.mark.parametrize(
    "verb,module",
    [
        ("data-race", data_race_analyzer),
        ("guarded-port", guarded_port_analyzer),
        ("async-queue", async_queue_analyzer),
        ("assert", assert_analyzer),
        ("check", topology_checks),
    ],
)
def test_subcommand_routes_to_its_analyzer(verb, module, monkeypatch):
    """Each deep-dive verb delegates to that analyzer's run(), with the parsed
    source path, and returns its exit code unchanged."""
    seen = {}

    def fake_run(args):
        seen["path"] = args.path
        return 42

    monkeypatch.setattr(module, "run", fake_run)

    assert fprime_lint.main([verb, "/proj"]) == 42
    assert seen["path"] == Path("/proj")


def test_deep_dive_parses_its_own_flags(monkeypatch):
    """A subcommand-specific flag reaches the delegated analyzer."""
    seen = {}

    def fake_run(args):
        seen["args"] = args
        return 0

    monkeypatch.setattr(guarded_port_analyzer, "run", fake_run)

    fprime_lint.main(["guarded-port", "/proj", "--call-chains", "--deployment", "D"])

    assert seen["args"].call_chains is True
    assert seen["args"].deployment == "D"


def test_bare_path_runs_the_aggregate(monkeypatch):
    """No verb means the aggregate, with the bare token taken as the path."""
    seen = {}

    def fake_aggregate(args):
        seen["args"] = args
        return 0

    monkeypatch.setattr(fprime_lint, "run_aggregate", fake_aggregate)

    fprime_lint.main(["/proj", "--deployment", "D"])

    assert seen["args"].path == Path("/proj")
    assert seen["args"].deployment == "D"


def test_all_alias_runs_the_aggregate(monkeypatch):
    """'all' is the explicit alias for the aggregate."""
    seen = {}

    def fake_aggregate(args):
        seen["args"] = args
        return 0

    monkeypatch.setattr(fprime_lint, "run_aggregate", fake_aggregate)

    fprime_lint.main(["all", "/proj"])

    assert seen["args"].path == Path("/proj")


def test_deployment_value_is_not_mistaken_for_a_subcommand(monkeypatch):
    """--deployment consumes its value, so 'assert' as a deployment name does not
    route to the assert deep-dive."""
    seen = {}
    monkeypatch.setattr(
        fprime_lint, "run_aggregate", lambda args: seen.setdefault("dep", args.deployment) or 0
    )

    fprime_lint.main(["--deployment", "assert", "/proj"])

    assert seen["dep"] == "assert"


# ----------------------------------------------------------------------
# Aggregate: one graph load, merged findings
# ----------------------------------------------------------------------


def _fake_graph():
    flow = SimpleNamespace(
        is_empty=False, strict=True, stats_precise=10, stats_conservative=0
    )
    return SimpleNamespace(instances={"a": object(), "b": object()}, flow=flow)


def _agg_args(**overrides):
    base = {
        "path": Path("/proj"),
        "deployment": None,
        "jobs": None,
        "permissive": False,
        "verbose": False,
        "output": None,
        "json": False,
        "fail_on": "error",
        "select": None,
        "list": False,
    }
    base.update(overrides)
    return SimpleNamespace(**base)


def _wire_aggregate(monkeypatch, *, check_findings, adapter_findings):
    """Point the aggregate at a stub graph, a stub check runner and one stub
    adapter, and count how many times the graph/flow are built."""
    graph = _fake_graph()
    loads = {"graph": 0, "flow": 0}

    def fake_load_flow(_args, allow_empty=False):
        loads["flow"] += 1
        return graph.flow

    def fake_load_graph(_args, _flow):
        loads["graph"] += 1
        return graph

    def fake_run_checks(_graph, selected):
        # Honor selection the way the real run_checks does.
        if selected is None:
            return list(check_findings), []
        return [f for f in check_findings if f.check in selected], []

    monkeypatch.setattr(fprime_lint.cli, "load_flow", fake_load_flow)
    monkeypatch.setattr(fprime_lint.cli, "load_graph", fake_load_graph)
    monkeypatch.setattr(fprime_lint, "run_checks", fake_run_checks)
    monkeypatch.setattr(
        fprime_lint,
        "ADAPTERS",
        [
            fprime_lint.Adapter(
                "guarded-port",
                "Guarded-port deadlocks",
                True,
                lambda _g: list(adapter_findings),
            )
        ],
    )
    return graph, loads


def test_aggregate_merges_checks_and_adapters_over_one_load(monkeypatch, capsys):
    warn = Finding("data-race", Severity.WARNING, "a.m", "member raced", [])
    err = Finding("guarded-port", Severity.ERROR, "a -> b -> a", "deadlock", [], "ABBA")
    _graph, loads = _wire_aggregate(
        monkeypatch, check_findings=[warn], adapter_findings=[err]
    )

    code = fprime_lint.run_aggregate(_agg_args())

    # One ERROR in the union, so --fail-on error (default) returns 1.
    assert code == 1
    # The graph and flow are built exactly once for the whole aggregate.
    assert loads == {"graph": 1, "flow": 1}

    out = capsys.readouterr().out
    assert "Analyses run:" in out
    assert "data-race" in out and "guarded-port" in out
    assert "[ERROR] a -> b -> a" in out
    assert "[WARNING] a.m" in out


def test_select_narrows_the_analyses(monkeypatch, capsys):
    warn = Finding("data-race", Severity.WARNING, "a.m", "member raced", [])
    err = Finding("guarded-port", Severity.ERROR, "a -> b -> a", "deadlock", [], "ABBA")
    _wire_aggregate(monkeypatch, check_findings=[warn], adapter_findings=[err])

    # Only the data-race check; the guarded-port adapter is not selected.
    code = fprime_lint.run_aggregate(_agg_args(select="data-race"))

    out = capsys.readouterr().out
    assert "[WARNING] a.m" in out
    assert "guarded-port" not in out
    # No error remains in the union, so the default error gate passes.
    assert code == 0


def test_unknown_select_id_is_rejected(monkeypatch, caplog):
    _wire_aggregate(monkeypatch, check_findings=[], adapter_findings=[])

    assert fprime_lint.run_aggregate(_agg_args(select="nope")) == 1
    assert "Unknown analysis id(s): nope" in caplog.text


def test_json_shape_is_a_single_findings_array(monkeypatch, capsys):
    warn = Finding("data-race", Severity.WARNING, "a.m", "member raced", ["ev"])
    err = Finding("guarded-port", Severity.ERROR, "a -> b -> a", "deadlock", [], "ABBA")
    _wire_aggregate(monkeypatch, check_findings=[warn], adapter_findings=[err])

    fprime_lint.run_aggregate(_agg_args(json=True, fail_on="never"))

    payload = json.loads(capsys.readouterr().out)
    assert set(payload) >= {"findings", "skipped", "summary", "analyses_run"}
    # Ranked ERROR-first, and each finding carries the analysis id under both keys.
    assert payload["findings"][0]["severity"] == "error"
    assert payload["findings"][0]["analysis"] == "guarded-port"
    assert payload["findings"][0]["check"] == "guarded-port"
    assert {f["analysis"] for f in payload["findings"]} == {"data-race", "guarded-port"}
    assert payload["summary"]["guarded-port"]["error"] == 1


@pytest.mark.parametrize(
    "fail_on,expected",
    [("error", 1), ("warning", 2), ("info", 2), ("never", 0)],
)
def test_fail_on_gates_over_the_union(monkeypatch, fail_on, expected):
    warn = Finding("data-race", Severity.WARNING, "a.m", "member raced", [])
    err = Finding("guarded-port", Severity.ERROR, "a -> b -> a", "deadlock", [], "ABBA")
    _wire_aggregate(monkeypatch, check_findings=[warn], adapter_findings=[err])

    code = fprime_lint.run_aggregate(_agg_args(fail_on=fail_on))

    # The count of findings at or above the threshold, across every analysis.
    assert code == expected


def test_aggregate_dedupes_identical_findings(monkeypatch, capsys):
    dup = Finding("data-race", Severity.WARNING, "a.m", "member raced", [])
    _wire_aggregate(
        monkeypatch, check_findings=[dup, dup], adapter_findings=[]
    )

    fprime_lint.run_aggregate(_agg_args(fail_on="never"))

    assert capsys.readouterr().out.count("[WARNING] a.m") == 1


def test_flow_dependent_adapter_is_skipped_without_cpp(monkeypatch, capsys):
    """With no C++ flow, a flow-requiring adapter is skipped with a note, not run."""
    graph, _loads = _wire_aggregate(monkeypatch, check_findings=[], adapter_findings=[])
    graph.flow.is_empty = True  # empty + strict => flow unavailable

    fprime_lint.run_aggregate(_agg_args(fail_on="never"))

    assert "SKIPPED guarded-port: needs C++ call-flow analysis" in capsys.readouterr().out


# ----------------------------------------------------------------------
# --list
# ----------------------------------------------------------------------


def test_list_names_analyses_and_needs_no_source(capsys):
    assert fprime_lint.main(["--list"]) == 0

    out = capsys.readouterr().out
    assert "data-race" in out
    assert "guarded-port" in out
    assert "needs C++ flow" in out
    assert "Deep-dive subcommands" in out
