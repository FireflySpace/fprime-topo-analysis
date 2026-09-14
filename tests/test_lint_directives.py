"""Tests for the reusable `# fprime-lint` directive parser and the index that
resolves single-thread marks to component ports (directly and via interface
imports). These need no FPP toolchain - they read raw .fpp text."""

from pathlib import Path

from fprime_topology_analysis.lint_directives import (
    Directive,
    FppDirectiveIndex,
    parse_directive,
)

TOPOLOGIES = Path(__file__).parent / "topologies"


def test_parse_directive_reads_name_and_optional_value():
    assert parse_directive("fprime-lint single-thread") == Directive(
        "single-thread", None
    )
    assert parse_directive("  fprime-lint single-thread  ") == Directive(
        "single-thread", None
    )
    # A stray extra leading '#' (## fprime-lint ...) is tolerated.
    assert parse_directive("# fprime-lint single-thread") == Directive(
        "single-thread", None
    )
    # The value form the parser is kept general for - a future disable=FTA-NNNNN.
    assert parse_directive("fprime-lint disable=FTA-10101") == Directive(
        "disable", "FTA-10101"
    )


def test_parse_directive_rejects_non_directives():
    assert parse_directive("just a normal comment") is None
    assert parse_directive("fprime-lintsingle-thread") is None  # needs whitespace
    assert parse_directive("fprime-lint") is None  # needs a directive name
    assert parse_directive("") is None


def test_index_resolves_interface_import_and_direct_marks():
    """A mark on an interface port applies to the importing component; a mark on a
    component's own port applies directly; unmarked ports are not flagged."""
    index = FppDirectiveIndex.from_files(
        [
            TOPOLOGIES / "single_thread_iface.fpp",
            TOPOLOGIES / "single_thread_direct.fpp",
        ]
    )

    assert not index.is_empty
    # Interface Framer.dataIn is marked; DataFramer imports Framer -> flagged.
    assert index.is_single_thread("ST.DataFramer", "dataIn")
    # Sink.dataIn is marked directly on the component (trailing directive).
    assert index.is_single_thread("ST.Sink", "dataIn")
    # An unmarked port, and an unmarked component, are not flagged.
    assert not index.is_single_thread("ST.Producer", "kick")
    assert not index.is_single_thread("ST.DataFramer", "someOtherPort")


def test_index_is_empty_without_any_directive(tmp_path):
    source = tmp_path / "plain.fpp"
    source.write_text(
        "module M {\n"
        "  passive component C {\n"
        "    sync input port p: T\n"
        "  }\n"
        "}\n"
    )

    assert FppDirectiveIndex.from_files([source]).is_empty


def test_index_finds_importer_in_a_separate_file(tmp_path):
    """The real Svc.Framer shape: the marked interface and the importing component
    live in different files. Pass 2 picks up the importer even though its file has
    no directive of its own."""
    iface = tmp_path / "framer_iface.fpp"
    iface.write_text(
        "module Svc {\n"
        "  interface Framer {\n"
        "    # fprime-lint single-thread\n"
        "    sync input port dataIn: Fw.Com\n"
        "  }\n"
        "}\n"
    )
    comp = tmp_path / "framer.fpp"
    comp.write_text(
        "module App {\n"
        "  passive component DataFramer {\n"
        "    import Svc.Framer\n"
        "  }\n"
        "}\n"
    )

    index = FppDirectiveIndex.from_files([iface, comp])

    assert index.is_single_thread("App.DataFramer", "dataIn")
