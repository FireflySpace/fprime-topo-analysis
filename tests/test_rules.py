"""Tests for the FTA rule-code registry, --explain, and the terse headline.

These are pure - no FPP or libclang tool chain - so they pin the registry's
stability (codes, labels, analysis ids), the explain command, the shared terse
finding headline, and that the README's generated registry section is in sync.
"""

from pathlib import Path

from fprime_topology_analysis import fprime_lint, rules
from fprime_topology_analysis.checks import CHECKS

REPO_ROOT = Path(__file__).resolve().parent.parent


# ----------------------------------------------------------------------
# Registry shape
# ----------------------------------------------------------------------


def test_every_code_is_well_formed():
    for code, rule in rules.RULES.items():
        assert code == rule.code
        assert code.startswith("FTA-") and code[4:].isdigit()
        # Short labels are at most four words.
        assert 1 <= len(rule.label.split()) <= 4, code
        assert rule.description.strip()


def test_codes_are_unique_and_grouped_by_analysis_block():
    assert len(rules.RULES) == len({r.code for r in rules.RULES.values()})
    # The leading digit is the analysis block, so every code for one analysis
    # shares a block.
    block_of_analysis = {}
    for rule in rules.RULES.values():
        block = rule.code[4]
        block_of_analysis.setdefault(rule.analysis, block)
        assert block_of_analysis[rule.analysis] == block, rule.code


def test_every_analysis_id_is_a_real_check_or_adapter():
    known = {c.id for c in CHECKS} | fprime_lint._adapter_ids()
    for rule in rules.RULES.values():
        assert rule.analysis in known, rule.analysis


def test_every_check_and_adapter_has_at_least_one_code():
    analyses_with_codes = {r.analysis for r in rules.RULES.values()}
    for check in CHECKS:
        assert check.id in analyses_with_codes, check.id
    for adapter_id in fprime_lint._adapter_ids():
        assert adapter_id in analyses_with_codes, adapter_id


# ----------------------------------------------------------------------
# label / explain / --explain
# ----------------------------------------------------------------------


def test_label_looks_up_and_degrades():
    assert rules.label(rules.FTA_DATA_RACE) == "member data race"
    assert rules.label("FTA-99999") == ""
    assert rules.label("") == ""


def test_explain_prints_code_label_and_flavor(capsys):
    assert fprime_lint.main(["--explain", rules.FTA_ASSERT_BYTESTREAM]) == 0

    out = capsys.readouterr().out
    assert rules.FTA_ASSERT_BYTESTREAM in out
    assert "assert via byte stream" in out
    # The flavor - here, the unauthenticated-reboot framing - is in the body.
    assert "UNAUTHENTICATED" in out


def test_explain_unknown_code_errors(caplog):
    assert fprime_lint.main(["--explain", "FTA-00000"]) == 1
    assert "Unknown rule code" in caplog.text


def test_priority_window_explain_states_inheritance_caveat(capsys):
    fprime_lint.main(["--explain", rules.FTA_PRIORITY_WINDOW])

    out = capsys.readouterr().out
    assert "PTHREAD_PRIO_INHERIT" in out
    assert "bounded" in out.lower()


# ----------------------------------------------------------------------
# Terse headline
# ----------------------------------------------------------------------


def test_headline_is_code_subject_label():
    line = rules.headline("WARNING", rules.FTA_DATA_RACE, "T.a.m_v")
    assert line == "[WARNING] FTA-10101  T.a.m_v  member data race"


def test_headline_with_suffix_and_bare_finding():
    assert (
        rules.headline("ERROR", rules.FTA_GUARDED_ABBA, "a -> b -> a", "(d2)")
        == "[ERROR] FTA-20101  a -> b -> a  ABBA deadlock  (d2)"
    )
    # A codeless (synthetic) finding degrades to the old "[SEV] subject" line.
    assert rules.headline("INFO", "", "thing") == "[INFO] thing"


# ----------------------------------------------------------------------
# README registry section stays generated-in-sync
# ----------------------------------------------------------------------


def test_readme_registry_section_matches_registry():
    readme = (REPO_ROOT / "README.md").read_text()
    begin, end = "<!-- BEGIN RULE REGISTRY -->", "<!-- END RULE REGISTRY -->"
    assert begin in readme and end in readme
    section = readme.split(begin, 1)[1].split(end, 1)[0].strip()
    assert section == rules.registry_markdown()
