"""Tests for loading FPP topology analysis data."""

from fprime_python_model.semantics.types_values import FloatKind, FloatType, IntegerType
from fprime_python_model.semantics.types_values import PrimitiveIntKind, PrimitiveIntType

from fprime_topology_analysis.topology_graph import PortKey, _AnalysisTranslator


def test_spontaneous_cycle_source_is_a_named_thread(graph_builder):
    """A passive component that emits a connected output from no input handler -
    a timer's main-driven loop - is a thread root named for the instance, so the
    ports it drives resolve to it instead of <unknown>."""
    graph = graph_builder("spontaneous_source")

    assert "<thread:SP.timer>" in graph.threads_reaching(PortKey("SP.worker", "cycleIn"))
    assert graph.threads_reaching(PortKey("SP.worker", "cycleIn")) == {"<thread:SP.timer>"}


def test_unconnected_port_reaches_no_thread_not_unknown(graph_builder):
    """An unconnected input port is driven by nothing, so no thread reaches it -
    an empty set, never <unknown>, which would manufacture a phantom race."""
    graph = graph_builder("spontaneous_source")

    assert graph.threads_reaching(PortKey("SP.worker", "unused")) == set()


def test_analysis_translator_supports_numeric_type_tags():
    translator = object.__new__(_AnalysisTranslator)

    integer = translator.translate_type({"PrimitiveInt": {"kind": {"U32": {}}}})
    arbitrary_integer = translator.translate_type({"Integer": {}})
    floating_point = translator.translate_type({"Float": {"kind": {"F32": {}}}})

    assert integer == PrimitiveIntType(PrimitiveIntKind.U32)
    assert arbitrary_integer == IntegerType()
    assert floating_point == FloatType(FloatKind.F32)
