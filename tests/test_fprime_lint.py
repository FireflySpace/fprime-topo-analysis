"""Tests for the unified fprime-lint CLI: dispatch, aggregate merge, and gates.

The routing and aggregate plumbing are exercised with injected fakes (a stub
graph, stubbed check/adapter producers) so no FPP or libclang tool chain is
needed - the same discipline as test_data_race_analyzer.py and test_checks.py.
"""

import json
import re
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
from fprime_topology_analysis import rules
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
        "all_deployments": False,
        "jobs": None,
        "permissive": False,
        "verbose": False,
        "output": None,
        "json": False,
        "fail_on": "error",
        "severity": None,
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


def test_aggregate_report_is_terse_with_codes_and_legend(monkeypatch, capsys):
    """A finding renders as [SEV] FTA-NNNNN subject label with data tokens - no
    prose message line - and the legend carries the flavor once."""
    warn = Finding(
        "data-race",
        Severity.WARNING,
        "a.m_v",
        "m_v is reached by 2 threads.",
        ["threads (2): x, y"],
        code=rules.FTA_DATA_RACE,
    )
    _wire_aggregate(monkeypatch, check_findings=[warn], adapter_findings=[])

    fprime_lint.run_aggregate(_agg_args(fail_on="never"))

    out = capsys.readouterr().out
    # Terse headline: severity, code, subject, <=4-word label - no sentence.
    assert "[WARNING] FTA-10101  a.m_v  member data race" in out
    assert "m_v is reached by 2 threads." not in out  # prose message dropped
    assert "threads (2): x, y" in out  # bare data token kept
    # Legend states the --explain hint and lists the code block present.
    assert "fprime-lint --explain FTA-NNNNN" in out
    assert "FTA-10101  member data race" in out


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
    assert "Unknown analysis id(s) or rule code(s): nope" in caplog.text


def test_select_accepts_fta_codes(monkeypatch, capsys):
    """An FTA-NNNNN code selects the analysis that owns it (rules.py), so a code
    narrows the run exactly as its analysis id would. Mixed with ids, too."""
    warn = Finding("data-race", Severity.WARNING, "a.m", "member raced", [])
    err = Finding("guarded-port", Severity.ERROR, "a -> b -> a", "deadlock", [], "ABBA")
    _wire_aggregate(monkeypatch, check_findings=[warn], adapter_findings=[err])

    # FTA-10101 is owned by the data-race analysis; the guarded-port adapter is
    # not selected, so its ERROR stays out and the default gate passes.
    code = fprime_lint.run_aggregate(_agg_args(select=rules.FTA_DATA_RACE))

    out = capsys.readouterr().out
    assert "[WARNING] a.m" in out
    assert "a -> b -> a" not in out
    assert code == 0


def test_select_maps_codes_and_ids_to_analyses():
    """_resolve_selection resolves a mixed id/code list to the owning analyses,
    tolerates surrounding whitespace, and flags an unknown token."""
    args = SimpleNamespace(select=f"data-race, {rules.FTA_GUARDED_ABBA}")
    selected, error = fprime_lint._resolve_selection(args)
    assert error is None
    assert selected == {"data-race", "guarded-port"}

    # A code for a registry check maps to that check's id.
    selected, error = fprime_lint._resolve_selection(
        SimpleNamespace(select=rules.FTA_UNDOCUMENTED_TELEMETRY)
    )
    assert error is None
    assert selected == {"undocumented-interface"}

    selected, error = fprime_lint._resolve_selection(
        SimpleNamespace(select="data-race,FTA-99999")
    )
    assert error == 1


def test_async_queue_collapses_command_opcode_producers(monkeypatch):
    """A command queue is one queue per async opcode, all fed by the one
    dispatcher output. Those collapse to one finding per (destination, producer,
    drain) counting the opcodes, while a plain data port stays its own row."""
    aq = async_queue_analyzer
    prod = aq.InboundProducer(
        source="top.dispatcher.cmdSend",
        thread_kind="active",
        thread_priority=70,
        emit_context="cpp:async-only",
    )
    row = aq.QueueGroup(
        destination="top.target",
        queue_size=10,
        drain_thread_kind="active",
        drain_thread_priority=60,
        drain_drain_source=None,
        drain_context="",
        inbound_ports=[
            aq.InboundAsyncPortGroup(
                destination_port=f"cmdIn:{op}", data_type="Fw.Cmd", producers=[prod]
            )
            for op in ("ADD", "CHANGE", "DELETE")
        ]
        + [
            aq.InboundAsyncPortGroup(
                destination_port="dataIn", data_type="D", producers=[prod]
            )
        ],
        inbound=[],
        data_types=[],
        total_production_hz=None,
        consumer_rate_hz=None,
        queue_fill_time_s=None,
    )
    graph = SimpleNamespace(
        instances={"top.target": SimpleNamespace(cmd_port="cmdIn")}
    )
    monkeypatch.setattr(aq, "analyze", lambda *_a, **_k: [row])
    monkeypatch.setattr(aq, "find_requeue_drops", lambda *_a, **_k: [])

    findings = fprime_lint._async_queue_findings(graph)

    cmd = [f for f in findings if f.subject == "top.target.cmdIn"]
    data = [f for f in findings if f.subject == "top.target.dataIn"]
    # Three opcodes collapse to one row; the data port keeps its own.
    assert len(cmd) == 1
    assert "3 async commands from top.dispatcher.cmdSend" in cmd[0].message
    assert "async commands: 3" in cmd[0].evidence
    assert cmd[0].code == rules.FTA_ASYNC_PRODUCER_OUTRANKS
    # Stage-3: dispatcher.cmdSend is a self-throttled control-plane producer (one
    # command per message off its own bounded queue), with no burst/loop evidence
    # it can sustain a rate above the drain, so the priority ordering is INFO, not
    # WARNING. WARNING is now reserved for a producer that can burst.
    assert cmd[0].severity == Severity.INFO
    assert len(data) == 1
    assert "cmdIn" not in data[0].subject.split(".")[-1]


def test_async_queue_warns_only_on_burst_and_resolves_passive_relay(
    model_builder, flow_map_builder
):
    """The async-queue rework, end to end on a real topology:

    * burster (priority 90) drives its emit in a loop -> can sustain a burst above
      the drain -> WARNING.
    * steady (priority 80) emits once per message -> a bare priority ordering ->
      INFO (the shape the old check flagged WARNING).
    * relay is a passive forwarder with no thread of its own; resolving its real
      enqueue thread (driver, priority 70) surfaces the inversion the old check
      missed - at INFO, since it is not a burst.
    """
    from fprime_topology_analysis.port_flow import PortFlowMap
    from fprime_topology_analysis.topology_graph import TopologyGraph

    flow = PortFlowMap.permissive(flow_map_builder("AsyncQueueBurst.cpp"))
    graph = TopologyGraph(model_builder("async_queue_burst"), flow=flow).load()

    findings = fprime_lint._async_queue_findings(graph)
    inv = [f for f in findings if f.subject == "RegTest.sink.dataIn"]
    assert all(f.code == rules.FTA_ASYNC_PRODUCER_OUTRANKS for f in inv)

    by_producer = {}
    for finding in inv:
        for who in ("burster", "steady", "relay"):
            if who in finding.message:
                by_producer[who] = finding

    assert by_producer["burster"].severity == Severity.WARNING
    assert by_producer["steady"].severity == Severity.INFO
    # The passive relay's own thread is None; its real driver (active, priority 70)
    # is recovered, so the inversion is surfaced (at INFO - not a burst).
    assert by_producer["relay"].severity == Severity.INFO
    assert "active priority 70" in by_producer["relay"].message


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
# Severity rollup in the summary, and the --severity output filter
# ----------------------------------------------------------------------


def test_summary_leads_with_severity_rollup_errors_first(monkeypatch, capsys):
    """The total Findings line carries an errors-first per-severity split."""
    err = Finding("guarded-port", Severity.ERROR, "a -> b -> a", "deadlock", [], "ABBA")
    warn = Finding("data-race", Severity.WARNING, "a.m", "member raced", [])
    info = Finding("data-race", Severity.INFO, "a.n", "noted", [])
    _wire_aggregate(
        monkeypatch, check_findings=[warn, info], adapter_findings=[err]
    )

    fprime_lint.run_aggregate(_agg_args(fail_on="never"))

    out = capsys.readouterr().out
    # 3 distinct issues across 3 instances (nothing collapses here), split
    # errors-first with the middle-dot separator.
    assert "Findings:" in out
    assert "3 issue(s) across 3 instance(s)   —   1 error · 1 warning · 1 info" in out


def test_rollup_always_shows_error_count_even_when_zero(monkeypatch, capsys):
    """A run with no errors still leads with `0 error`, dropping a zero info."""
    warn = Finding("data-race", Severity.WARNING, "a.m", "member raced", [])
    _wire_aggregate(monkeypatch, check_findings=[warn], adapter_findings=[])

    fprime_lint.run_aggregate(_agg_args(fail_on="never"))

    out = capsys.readouterr().out
    assert "1 issue(s) across 1 instance(s)   —   0 error · 1 warning" in out
    assert "0 error · 1 warning ·" not in out  # zero info dropped, no third segment


def test_severity_filter_drops_non_errors_from_text_but_keeps_full_rollup(
    monkeypatch, capsys
):
    """--severity error hides warnings from the detail, but the rollup and the
    per-analysis index stay full and a filter note is shown."""
    err = Finding(
        "guarded-port", Severity.ERROR, "a -> b -> a", "deadlock", [], "ABBA"
    )
    warn = Finding("data-race", Severity.WARNING, "a.m", "member raced", [])
    _wire_aggregate(monkeypatch, check_findings=[warn], adapter_findings=[err])

    fprime_lint.run_aggregate(_agg_args(severity="error", fail_on="never"))

    out = capsys.readouterr().out
    assert "[ERROR] a -> b -> a" in out  # the error survives the filter
    assert "[WARNING] a.m" not in out  # the warning is hidden from the detail
    # Rollup and the per-analysis index still count the full set.
    assert "2 issue(s) across 2 instance(s)   —   1 error · 1 warning" in out
    assert "data-race" in out.split("Findings by analysis")[1]  # index keeps it
    assert "(showing: error and above)" in out


def test_severity_filter_drops_non_errors_from_json_but_keeps_full_summary(
    monkeypatch, capsys
):
    """--severity error trims the JSON findings array but the summary stays full."""
    err = Finding(
        "guarded-port", Severity.ERROR, "a -> b -> a", "deadlock", [], "ABBA"
    )
    warn = Finding("data-race", Severity.WARNING, "a.m", "member raced", [])
    _wire_aggregate(monkeypatch, check_findings=[warn], adapter_findings=[err])

    fprime_lint.run_aggregate(
        _agg_args(json=True, severity="error", fail_on="never")
    )

    payload = json.loads(capsys.readouterr().out)
    # Only the error is in the array; the warning is dropped.
    assert {f["severity"] for f in payload["findings"]} == {"error"}
    assert {f["analysis"] for f in payload["findings"]} == {"guarded-port"}
    # The summary is unfiltered: it still reports the warning.
    assert payload["summary"]["data-race"]["warning"] == 1
    assert payload["summary"]["guarded-port"]["error"] == 1


def test_fail_on_counts_full_set_under_active_severity(monkeypatch):
    """--severity trims the printout only; --fail-on still counts the full union,
    so warnings hidden from view still drive the exit code."""
    err = Finding(
        "guarded-port", Severity.ERROR, "a -> b -> a", "deadlock", [], "ABBA"
    )
    warn = Finding("data-race", Severity.WARNING, "a.m", "member raced", [])
    _wire_aggregate(monkeypatch, check_findings=[warn], adapter_findings=[err])

    # Warnings are hidden from the report, but the gate counts both (error+warning).
    code = fprime_lint.run_aggregate(_agg_args(severity="error", fail_on="warning"))

    assert code == 2


# ----------------------------------------------------------------------
# Instance consolidation: the same issue on many instances of one component type
# collapses to one row (mirroring the data-race deep-dive), while the gate still
# counts each real occurrence.
# ----------------------------------------------------------------------


def _typed_graph(instance_types):
    """A stub graph whose instances carry an FPP component type (component_name),
    so consolidation can map an instance to its type - the same shape the
    data-race analyzer's tests use, plus the flow attrs the aggregate summary
    reads."""
    flow = SimpleNamespace(
        is_empty=False, strict=True, stats_precise=10, stats_conservative=0
    )
    instances = {
        name: SimpleNamespace(component_name=type_name)
        for name, type_name in instance_types.items()
    }
    return SimpleNamespace(instances=instances, flow=flow)


def _wire_aggregate_with_graph(
    monkeypatch, graph, *, check_findings, adapter_findings=()
):
    """Point the aggregate at a supplied (typed) graph and stub producers."""

    def fake_load_flow(_args, allow_empty=False):
        return graph.flow

    monkeypatch.setattr(fprime_lint.cli, "load_flow", fake_load_flow)
    monkeypatch.setattr(fprime_lint.cli, "load_graph", lambda _a, _f: graph)

    def fake_run_checks(_graph, selected):
        if selected is None:
            return list(check_findings), []
        return [f for f in check_findings if f.check in selected], []

    monkeypatch.setattr(fprime_lint, "run_checks", fake_run_checks)
    monkeypatch.setattr(
        fprime_lint,
        "ADAPTERS",
        [
            fprime_lint.Adapter(
                "guarded-port", "d", True, lambda _g: list(adapter_findings)
            )
        ],
    )


def test_consolidates_same_issue_across_instances_of_one_type(monkeypatch, capsys):
    """Three instances of one filter type each invoke the same unconnected port:
    one collapsed row naming the component type, with the instance count and list;
    the gate still counts all three real occurrences."""
    graph = _typed_graph(
        {
            "subsysA.filters.ctrl": "Sig.Filter",
            "subsysA.filters.pos": "Sig.Filter",
            "subsysA.filters.rate": "Sig.Filter",
            "other": "Sig.Other",
        }
    )
    findings = [
        Finding(
            "unconnected-port",
            Severity.ERROR,
            f"subsysA.filters.{inst}.getSourceSignal",
            "asserts every call",
            [f"ev-{inst}"],
            code=rules.FTA_UNCONNECTED_REACHABLE,
        )
        for inst in ("ctrl", "pos", "rate")
    ]
    _wire_aggregate_with_graph(monkeypatch, graph, check_findings=findings)

    code = fprime_lint.run_aggregate(_agg_args())  # default --fail-on error

    out = capsys.readouterr().out
    # One collapsed row, named by the component type, tagged with the count.
    assert out.count("[ERROR] FTA-50101") == 1
    assert "Sig.Filter.getSourceSignal" in out
    assert "(3 instances)" in out
    assert (
        "instances: subsysA.filters.ctrl, subsysA.filters.pos, subsysA.filters.rate" in out
    )
    # Summary shows both counts: 1 distinct issue across 3 instances.
    assert "1 issue(s) across 3 instance(s)" in out
    # The gate counts the full raw set (3 real occurrences), not the 1 row.
    assert code == 3


def test_consolidated_instance_list_is_capped(monkeypatch, capsys):
    """A group spanning more than the cap lists the first few, then (+N more)."""
    graph = _typed_graph({f"inst{i:02d}": "T.Widget" for i in range(11)})
    findings = [
        Finding(
            "data-race",
            Severity.WARNING,
            f"inst{i:02d}.m_level",
            "raced",
            [],
            code=rules.FTA_DATA_RACE,
        )
        for i in range(11)
    ]
    _wire_aggregate_with_graph(monkeypatch, graph, check_findings=findings)

    fprime_lint.run_aggregate(_agg_args(fail_on="never"))

    out = capsys.readouterr().out
    assert out.count("[WARNING] FTA-10101") == 1
    assert "(11 instances)" in out
    assert "(+3 more)" in out  # 11 instances, cap 8


def test_consolidation_keeps_genuinely_different_findings_separate(
    monkeypatch, capsys
):
    """Only findings sharing (check, code, severity, component type, relative
    subject) collapse; a different relative subject, component type or code stays
    its own row."""
    graph = _typed_graph({"a1": "T.A", "a2": "T.A", "b1": "T.B"})
    findings = [
        # a1.m + a2.m: same type, code, relative -> collapse.
        Finding("data-race", Severity.WARNING, "a1.m", "r", [], code=rules.FTA_DATA_RACE),
        Finding("data-race", Severity.WARNING, "a2.m", "r", [], code=rules.FTA_DATA_RACE),
        # different relative subject.
        Finding("data-race", Severity.WARNING, "a1.n", "r", [], code=rules.FTA_DATA_RACE),
        # different component type.
        Finding("data-race", Severity.WARNING, "b1.m", "r", [], code=rules.FTA_DATA_RACE),
        # same subject as a1.m but a different check/code.
        Finding(
            "single-thread-port",
            Severity.ERROR,
            "a1.m",
            "st",
            [],
            code=rules.FTA_SINGLE_THREAD_PORT,
        ),
    ]
    _wire_aggregate_with_graph(monkeypatch, graph, check_findings=findings)

    fprime_lint.run_aggregate(_agg_args(fail_on="never"))

    out = capsys.readouterr().out
    # 4 distinct issues across 5 raw findings.
    assert "4 issue(s) across 5 instance(s)" in out
    # The collapsed T.A.m row lists both instances; the singletons render as their
    # original subjects.
    assert "T.A.m" in out and "(2 instances)" in out
    assert "instances: a1, a2" in out
    assert "[WARNING] FTA-10101  a1.n" in out
    assert "[WARNING] FTA-10101  b1.m" in out
    assert "[ERROR] FTA-10201  a1.m" in out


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


# ----------------------------------------------------------------------
# --select tab-completion
# ----------------------------------------------------------------------


def test_select_completer_offers_all_ids_when_empty():
    all_ids = fprime_lint._check_ids() | fprime_lint._adapter_ids()
    assert set(fprime_lint._complete_select("")) == all_ids


def test_select_completer_filters_by_partial():
    assert fprime_lint._complete_select("as") == ["assert", "async-queue"]
    assert fprime_lint._complete_select("data") == ["data-race"]


def test_select_completer_carries_prefix_and_excludes_chosen():
    # The last comma-separated segment completes; earlier picks are kept and not re-offered.
    completions = fprime_lint._complete_select("data-race,as")
    assert completions == ["data-race,assert", "data-race,async-queue"]

    after_comma = fprime_lint._complete_select("data-race,")
    assert "data-race" not in [c.rsplit(",", 1)[-1] for c in after_comma]
    assert all(c.startswith("data-race,") for c in after_comma)


# ----------------------------------------------------------------------
# --all-deployments: one flow build reused across deployments, merged report
# ----------------------------------------------------------------------


def _wire_all_deployments(
    monkeypatch, *, deployments, findings_by_deployment, compile_commands=None
):
    """Point the --all-deployments path at fake discovery, artifacts, and flow /
    graph builders. The flow builder is counted (per compile_commands) so the
    "built once per shared build cache" behavior is testable, and each fake graph
    carries its deployment name so the stub check runner returns that deployment's
    findings. No FPP or libclang tool chain is touched."""
    if compile_commands is None:
        compile_commands = dict.fromkeys(deployments, "/build/compile_commands.json")

    sources = [
        SimpleNamespace(topology_name=name, deployment_dir=Path(f"/proj/{name}"))
        for name in deployments
    ]
    counters = {"flow_builds": 0, "flow_by_cc": {}}

    def fake_discover(_args):
        return sources

    def fake_available(source):
        cc = compile_commands.get(source.topology_name)
        return SimpleNamespace(
            topology_name=source.topology_name,
            deployment_dir=source.deployment_dir,
            compile_commands=Path(cc) if cc else None,
        )

    def fake_build_flow(artifacts, jobs=None, permissive=False, allow_empty=False):
        counters["flow_builds"] += 1
        key = str(artifacts.compile_commands)
        counters["flow_by_cc"][key] = counters["flow_by_cc"].get(key, 0) + 1
        return _fake_graph().flow

    def fake_build_graph(artifacts, _flow):
        graph = _fake_graph()
        graph.deployment = artifacts.topology_name
        return graph

    def fake_run_checks(graph, selected):
        produced = findings_by_deployment.get(graph.deployment, [])
        if selected is None:
            return list(produced), []
        return [f for f in produced if f.check in selected], []

    monkeypatch.setattr(fprime_lint.cli, "discover_deployment_sources", fake_discover)
    monkeypatch.setattr(fprime_lint.cli, "available_artifacts", fake_available)
    monkeypatch.setattr(fprime_lint.cli, "build_flow_from_artifacts", fake_build_flow)
    monkeypatch.setattr(fprime_lint.cli, "build_graph_from_artifacts", fake_build_graph)
    monkeypatch.setattr(fprime_lint, "run_checks", fake_run_checks)
    monkeypatch.setattr(fprime_lint, "ADAPTERS", [])
    return counters


def test_all_deployments_and_deployment_are_mutually_exclusive(caplog):
    """--all-deployments discovers every deployment itself, so pairing it with
    --deployment is rejected before any discovery or build."""
    assert fprime_lint.run_aggregate(
        _agg_args(all_deployments=True, deployment="D")
    ) == 1
    assert "cannot be combined with --deployment" in caplog.text


def test_flow_map_built_once_for_shared_compile_commands(monkeypatch):
    """Two deployments sharing one compile_commands build the C++ flow map once."""
    warn = Finding("data-race", Severity.WARNING, "a.m", "member raced", [])
    counters = _wire_all_deployments(
        monkeypatch,
        deployments=["d1", "d2"],
        findings_by_deployment={"d1": [warn], "d2": [warn]},
    )

    fprime_lint.run_all_deployments(_agg_args(all_deployments=True, fail_on="never"))

    assert counters["flow_builds"] == 1
    assert counters["flow_by_cc"] == {"/build/compile_commands.json": 1}


def test_flow_map_built_per_distinct_compile_commands(monkeypatch):
    """Deployments with different compile_commands get one flow build each."""
    warn = Finding("data-race", Severity.WARNING, "a.m", "member raced", [])
    counters = _wire_all_deployments(
        monkeypatch,
        deployments=["d1", "d2"],
        findings_by_deployment={"d1": [warn], "d2": [warn]},
        compile_commands={"d1": "/b1/cc.json", "d2": "/b2/cc.json"},
    )

    fprime_lint.run_all_deployments(_agg_args(all_deployments=True, fail_on="never"))

    assert counters["flow_builds"] == 2


def test_identical_findings_merge_into_one_row_tagged_with_both(monkeypatch, capsys):
    """A finding identical across deployments collapses to one row, tagged as
    common to all of them."""
    warn = Finding("data-race", Severity.WARNING, "a.m", "member raced", [])
    _wire_all_deployments(
        monkeypatch,
        deployments=["d1", "d2"],
        findings_by_deployment={"d1": [warn], "d2": [warn]},
    )

    fprime_lint.run_all_deployments(_agg_args(all_deployments=True, fail_on="never"))

    out = capsys.readouterr().out
    assert out.count("[WARNING] a.m") == 1
    assert "[WARNING] a.m  (all 2 deployments)" in out


def test_deployment_specific_finding_keeps_its_attribution(monkeypatch, capsys):
    """A finding present in only one deployment stays attributed to just it, while
    a shared one is tagged common-to-all."""
    shared = Finding("data-race", Severity.WARNING, "a.m", "member raced", [])
    only_d2 = Finding("buffer-ownership", Severity.ERROR, "b", "leaks a buffer", [])
    _wire_all_deployments(
        monkeypatch,
        deployments=["d1", "d2"],
        findings_by_deployment={"d1": [shared], "d2": [shared, only_d2]},
    )

    fprime_lint.run_all_deployments(_agg_args(all_deployments=True, fail_on="never"))

    out = capsys.readouterr().out
    assert "[ERROR] b  (d2)" in out
    assert "[WARNING] a.m  (all 2 deployments)" in out


@pytest.mark.parametrize(
    "fail_on,expected",
    [("error", 2), ("warning", 3), ("info", 3), ("never", 0)],
)
def test_all_deployments_fail_on_counts_the_union(monkeypatch, fail_on, expected):
    """The gate counts the merged union: one row per distinct finding, whichever
    subset of deployments it appears in."""
    shared_err = Finding("guarded-port", Severity.ERROR, "a -> b -> a", "deadlock", [])
    only_d2_err = Finding("buffer-ownership", Severity.ERROR, "b", "leaks", [])
    shared_warn = Finding("data-race", Severity.WARNING, "a.m", "member raced", [])
    _wire_all_deployments(
        monkeypatch,
        deployments=["d1", "d2"],
        findings_by_deployment={
            "d1": [shared_err, shared_warn],
            "d2": [shared_err, only_d2_err, shared_warn],
        },
    )
    # Union: shared_err (both) + only_d2_err (d2) + shared_warn (both)
    # => 2 distinct errors, 1 distinct warning.
    code = fprime_lint.run_all_deployments(
        _agg_args(all_deployments=True, fail_on=fail_on)
    )
    assert code == expected


def test_ungenerated_deployment_is_skipped_not_fatal(monkeypatch, capsys):
    """A discovered deployment with no compile_commands is skipped with a note;
    the rest of the sweep still runs."""
    warn = Finding("data-race", Severity.WARNING, "a.m", "member raced", [])
    _wire_all_deployments(
        monkeypatch,
        deployments=["d1", "d2"],
        findings_by_deployment={"d1": [warn]},
        compile_commands={"d1": "/build/cc.json", "d2": None},
    )

    code = fprime_lint.run_all_deployments(
        _agg_args(all_deployments=True, fail_on="never")
    )

    out = capsys.readouterr().out
    assert code == 0
    assert re.search(r"Deployments analyzed:\s+1\b", out)
    assert re.search(r"Deployments skipped:\s+1\b", out)
    assert "SKIPPED deployment d2: no compile_commands.json" in out


def test_single_thread_check_runs_and_attributes_through_all_deployments(
    model_builder, monkeypatch, capsys
):
    """The single-thread check is a registry check, so --all-deployments runs it
    per deployment - reading the `# fprime-lint` directive from raw .fpp - and the
    merged report attributes the violation to only the deployment whose wiring
    breaks the contract. Two deployments share the marked interface port; one
    fans it in from two threads (violation), the other from one (holds)."""
    from fprime_topology_analysis import cli
    from fprime_topology_analysis.port_flow import PortFlowMap
    from fprime_topology_analysis.topology_graph import TopologyGraph

    graphs = {
        "iface_two": TopologyGraph(
            model_builder("single_thread_iface"), flow=PortFlowMap.permissive()
        ).load(),
        "iface_one": TopologyGraph(
            model_builder("single_thread_ok"), flow=PortFlowMap.permissive()
        ).load(),
    }
    sources = [
        SimpleNamespace(topology_name=name, deployment_dir=Path(f"/proj/{name}"))
        for name in graphs
    ]

    def fake_available(source):
        return SimpleNamespace(
            topology_name=source.topology_name,
            deployment_dir=source.deployment_dir,
            compile_commands=Path("/build/cc.json"),
        )

    def fake_build_flow(artifacts, jobs=None, permissive=False, allow_empty=False):
        return PortFlowMap.permissive()

    def fake_build_graph(artifacts, _flow):
        return graphs[artifacts.topology_name]

    monkeypatch.setattr(cli, "discover_deployment_sources", lambda _a: sources)
    monkeypatch.setattr(cli, "available_artifacts", fake_available)
    monkeypatch.setattr(cli, "build_flow_from_artifacts", fake_build_flow)
    monkeypatch.setattr(cli, "build_graph_from_artifacts", fake_build_graph)
    # Real run_checks (so the check actually fires); no adapters.
    monkeypatch.setattr(fprime_lint, "ADAPTERS", [])

    code = fprime_lint.run_all_deployments(
        _agg_args(
            all_deployments=True, select="single-thread-port", fail_on="error"
        )
    )

    out = capsys.readouterr().out
    # The violation is reported once, tagged with only the two-thread deployment.
    assert "[ERROR] FTA-10201  ST.framer.dataIn" in out
    assert "(iface_two)" in out
    assert "all 2 deployments" not in out  # it does not hold in iface_one
    assert code == 1  # one merged error in the union


def test_all_deployments_json_carries_deployment_attribution(monkeypatch, capsys):
    """--json emits the per-finding deployment attribution and a top-level count."""
    shared = Finding("data-race", Severity.WARNING, "a.m", "member raced", [])
    only_d2 = Finding("buffer-ownership", Severity.ERROR, "b", "leaks", [])
    _wire_all_deployments(
        monkeypatch,
        deployments=["d1", "d2"],
        findings_by_deployment={"d1": [shared], "d2": [shared, only_d2]},
    )

    fprime_lint.run_all_deployments(
        _agg_args(all_deployments=True, json=True, fail_on="never")
    )

    payload = json.loads(capsys.readouterr().out)
    assert payload["deployments_analyzed"] == 2
    by_subject = {f["subject"]: f for f in payload["findings"]}
    assert by_subject["a.m"]["deployments"] == ["d1", "d2"]
    assert by_subject["a.m"]["common_to_all"] is True
    assert by_subject["b"]["deployments"] == ["d2"]
    assert by_subject["b"]["common_to_all"] is False


def test_all_deployments_rollup_and_per_deployment_err_and_severity(
    monkeypatch, capsys
):
    """--all-deployments leads the union with an errors-first split, tags each
    deployment line with its error count, and --severity trims the detail while
    the rollup, per-deployment index and --fail-on stay over the full union."""
    shared_warn = Finding("data-race", Severity.WARNING, "a.m", "member raced", [])
    only_d2_err = Finding("buffer-ownership", Severity.ERROR, "b", "leaks", [])
    _wire_all_deployments(
        monkeypatch,
        deployments=["d1", "d2"],
        findings_by_deployment={
            "d1": [shared_warn],
            "d2": [shared_warn, only_d2_err],
        },
    )

    # --severity error hides the warning from the detail; --fail-on warning still
    # counts the full union (1 error + 1 warning => 2).
    code = fprime_lint.run_all_deployments(
        _agg_args(all_deployments=True, severity="error", fail_on="warning")
    )

    out = capsys.readouterr().out
    # Merged union: 2 distinct issues across 2 instances (1 error + 1 warning),
    # errors-first split on the total line.
    assert "2 issue(s) across 2 instance(s)   —   1 error · 1 warning" in out
    # Per-deployment lines carry each deployment's own error count.
    assert re.search(r"d2\s+2\s+\(1 err\)", out)
    assert re.search(r"d1\s+1\s+\(0 err\)", out)
    # Detail is filtered to errors; the warning row is hidden but noted.
    assert "[ERROR] b  (d2)" in out
    assert "[WARNING] a.m" not in out
    assert "(showing: error and above)" in out
    # The gate still counts the hidden warning.
    assert code == 2


def test_consolidation_composes_with_deployment_merge(monkeypatch, capsys):
    """A group can span both instances and deployments: two deployments, each with
    two instances of one filter type raising the same unconnected-port issue,
    collapse to one row tagged with BOTH the deployment scope and the instance
    count, while the gate counts the full raw merged union."""
    types = {
        "d1": {"f1": "Sig.Filter", "f2": "Sig.Filter"},
        "d2": {"f1": "Sig.Filter", "f3": "Sig.Filter"},
    }

    def graph_for(name):
        flow = SimpleNamespace(
            is_empty=False, strict=True, stats_precise=1, stats_conservative=0
        )
        instances = {
            n: SimpleNamespace(component_name=t) for n, t in types[name].items()
        }
        return SimpleNamespace(instances=instances, flow=flow, deployment=name)

    def finding(inst):
        return Finding(
            "unconnected-port",
            Severity.ERROR,
            f"{inst}.getSourceSignal",
            "asserts every call",
            [],
            code=rules.FTA_UNCONNECTED_REACHABLE,
        )

    findings = {
        "d1": [finding("f1"), finding("f2")],
        "d2": [finding("f1"), finding("f3")],
    }
    sources = [
        SimpleNamespace(topology_name=n, deployment_dir=Path(f"/proj/{n}"))
        for n in types
    ]

    monkeypatch.setattr(
        fprime_lint.cli, "discover_deployment_sources", lambda _a: sources
    )
    monkeypatch.setattr(
        fprime_lint.cli,
        "available_artifacts",
        lambda s: SimpleNamespace(
            topology_name=s.topology_name,
            deployment_dir=s.deployment_dir,
            compile_commands=Path("/b/cc.json"),
        ),
    )
    def fake_build_flow(artifacts, jobs=None, permissive=False, allow_empty=False):
        return graph_for(artifacts.topology_name).flow

    monkeypatch.setattr(fprime_lint.cli, "build_flow_from_artifacts", fake_build_flow)
    monkeypatch.setattr(
        fprime_lint.cli,
        "build_graph_from_artifacts",
        lambda a, _f: graph_for(a.topology_name),
    )
    monkeypatch.setattr(
        fprime_lint,
        "run_checks",
        lambda g, sel: (list(findings[g.deployment]), [])
        if sel is None
        else ([f for f in findings[g.deployment] if f.check in sel], []),
    )
    monkeypatch.setattr(fprime_lint, "ADAPTERS", [])

    code = fprime_lint.run_all_deployments(
        _agg_args(all_deployments=True, fail_on="error")
    )

    out = capsys.readouterr().out
    # One consolidated row: the filter type, spanning both deployments and all
    # three distinct instances.
    assert out.count("[ERROR] FTA-50101") == 1
    assert "Sig.Filter.getSourceSignal" in out
    assert "(all 2 deployments, 3 instances)" in out
    assert "instances: f1, f2, f3" in out
    # 1 distinct issue across the 3-row merged union (f1 is shared -> one row).
    assert "1 issue(s) across 3 instance(s)" in out
    # The gate counts the full raw merged union: f1(both) + f2(d1) + f3(d2) = 3.
    assert code == 3
