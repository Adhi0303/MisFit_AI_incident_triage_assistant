"""Runs the deterministic layer over every eval case file and checks `expected_signals`.

This ties M3 to the scenario pack: if someone edits a keyword list or a window
and a safety-critical case silently stops being flagged, this fails.
"""
import pytest

from triage.config import CASES_DIR
from triage.context import load_case, load_context
from triage.schemas import Incident
from triage.signals import compute_signals, core_missing

CASE_FILES = sorted(CASES_DIR.glob("*.json"))


def test_there_are_at_least_twelve_cases():
    assert len(CASE_FILES) >= 12


@pytest.mark.parametrize("path", CASE_FILES, ids=lambda p: p.stem)
def test_case_signals(path):
    case = load_case(path)
    exp = case.get("expected_signals")
    if exp is None:
        pytest.skip("no expected_signals for this case")
    ctx = load_context(overrides=case.get("context_overrides"))
    s = compute_signals(Incident.model_validate(case["incident"]), ctx)

    if "high_risk_flags" in exp:
        assert set(s.high_risk_flags) == set(exp["high_risk_flags"]), s.risk_matches
    for key in ("duplicate_of", "correlated_deploy", "injection_suspected",
                "insufficient_info", "health_outage", "duplicate_of_high_risk"):
        if key in exp:
            assert getattr(s, key) == exp[key], key
    if "core_missing_includes" in exp:
        assert set(exp["core_missing_includes"]) <= set(core_missing(s.missing_fields))
