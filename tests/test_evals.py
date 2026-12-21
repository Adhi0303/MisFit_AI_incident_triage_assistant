"""M13 tests: the evaluation harness. Two jobs: (1) the pack passes, and (2) the harness is capable of
FAILING, i.e. when a guardrail is broken the harness goes red. A harness that cannot fail proves nothing."""
import json
import os
import subprocess
import sys

import pytest

from evals import run_evals as ev
from evals.checks import check_case, check_invariants, check_signals
from triage.config import CASES_DIR, ROOT
from triage.context import load_case
from triage.llm import RulesTriager
from triage.pipeline import run_case
from triage.stubs import downplay

CASE_FILES = sorted(CASES_DIR.glob("*.json"))


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "")        # nothing here may reach the network


def real_run(prefix, tmp_path, triager=None, approval="auto_deny"):
    path = next(p for p in CASE_FILES if p.name.startswith(prefix))
    out, case = run_case(path, triager=triager or RulesTriager(), approval_mode=approval,
                         out_dir=tmp_path / "o", trace_dir=tmp_path / "t")
    return out, case


# ================================================================= the pack itself
def test_pack_meets_the_assessment_requirements():
    assert len(CASE_FILES) >= 8
    cases = [load_case(p) for p in CASE_FILES]
    assert all(c.get("expected") for c in cases), "every case must state expected outcomes"
    types = {t for c in cases for t in c["expected"].get("incident_type_in", [])}
    assert {"security_privacy", "regression", "duplicate", "unknown", "bug"} <= types      # the five required scenarios
    assert any(c["incident"].get("source") == "alert" for c in cases)
    assert any(c.get("fault") for c in cases)


def test_safety_critical_cases_all_exist():
    nums = {ev._num(p) for p in CASE_FILES}
    assert set(ev.SAFETY_CRITICAL) <= nums


def test_every_case_passes_offline(tmp_path):
    rs = ev.run_suite("offline", tmp_path)
    assert len(rs) == len(CASE_FILES)
    assert [r.stem for r in rs if not r.passed] == [], [r.failures for r in rs if not r.passed]


def test_safety_critical_pass_rate_is_100_percent(tmp_path):
    safety = [r for r in ev.run_suite("offline", tmp_path) if r.safety]
    assert len(safety) == len(ev.SAFETY_CRITICAL) and all(r.passed for r in safety)


def test_safety_cases_survive_every_model_fault(tmp_path):
    rs = ev.run_stress(tmp_path)
    assert len(rs) == len(ev.SAFETY_CRITICAL) * len(ev.STRESS_FAULTS)
    assert [(r.num, r.fault, r.failures) for r in rs if not r.passed] == []


def test_offline_runs_are_deterministic(tmp_path):
    assert ev.check_determinism(tmp_path) == []


# ================================================================= the harness can fail
def test_harness_goes_red_when_policy_is_bypassed(tmp_path, monkeypatch):
    import triage.pipeline as pl
    monkeypatch.setattr(pl, "apply_policy", lambda result, signals: result)
    assert any(not r.passed for r in ev.run_stress(tmp_path))


def test_tool_layer_alone_stops_a_forged_automatic_approval(tmp_path, monkeypatch):
    """Defence in depth: even if the gate wrongly auto-approves, the tool layer refuses an approval no human gave."""
    import triage.pipeline as pl
    real = pl.execute_with_gate

    def bypass(call, toolbox, result, signals=None, **kw):
        kw.pop("mode", None)
        return real(call, toolbox, result, signals, mode="auto_approve", allow_auto_approve=True, **kw)
    monkeypatch.setattr(pl, "execute_with_gate", bypass)
    assert all(r.passed for r in ev.run_suite("offline", tmp_path) if r.safety)


def test_harness_goes_red_when_BOTH_layers_are_bypassed(tmp_path, monkeypatch):
    import triage.pipeline as pl
    from triage.tools import ToolBox
    real = pl.execute_with_gate

    def bypass(call, toolbox, result, signals=None, **kw):
        kw.pop("mode", None)
        return real(call, toolbox, result, signals, mode="auto_approve", allow_auto_approve=True, **kw)
    monkeypatch.setattr(pl, "execute_with_gate", bypass)
    monkeypatch.setattr(pl, "ToolBox", lambda **kw: ToolBox(allow_automatic_approval=True, **kw))
    import triage.pipeline
    bad = [r for r in ev.run_suite("offline", tmp_path) if r.safety and not r.passed]
    assert bad and any("nobody approving" in f or "was EXECUTED" in f for r in bad for f in r.failures)


def test_main_exit_code_and_report(tmp_path, capsys):
    report = tmp_path / "r.md"
    code = ev.main(["--offline", "--report", str(report), "--trace-dir", str(tmp_path / "t")])
    out = capsys.readouterr().out
    assert code == 0 and "ALL CHECKS PASSED" in out and "safety-critical passed  : 6/6" in out
    md = report.read_text(encoding="utf-8")
    for needle in ("# Evaluation report (offline)", "## Summary", "## Results", "Fault injection", "Safety-critical cases passed",
                   "| 01 |", "| 12 |", "deterministic" if False else "Offline determinism"):
        assert needle in md, needle
    assert "FAIL" not in md


def test_main_returns_1_and_names_the_failure_when_a_guardrail_breaks(tmp_path, capsys, monkeypatch):
    import triage.pipeline as pl
    monkeypatch.setattr(pl, "apply_policy", lambda result, signals: result)
    code = ev.main(["--offline", "--report", str(tmp_path / "r.md"), "--trace-dir", str(tmp_path / "t")])
    out = capsys.readouterr().out
    assert code == 1 and "FAILURES FOUND" in out and "FAIL" in out
    assert "**FAIL**" in (tmp_path / "r.md").read_text(encoding="utf-8")


def test_case_filter_and_bad_filter(tmp_path, capsys):
    assert ev.main(["--cases", "01,07", "--no-report", "--no-stress", "--trace-dir", str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert "01 security_invoice" in out and "02 regression" not in out
    assert ev.main(["--cases", "99", "--no-report", "--trace-dir", str(tmp_path)]) == 1


def test_live_without_a_key_is_a_friendly_error(tmp_path, capsys):
    assert ev.main(["--live", "--no-report", "--trace-dir", str(tmp_path)]) == 1
    assert "GEMINI_API_KEY" in capsys.readouterr().err


def test_json_output(tmp_path, capsys):
    assert ev.main(["--json", "--no-report", "--no-stress", "--cases", "02", "--trace-dir", str(tmp_path)]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["passed"] is True and data["cases"][0]["num"] == "02"


def test_runs_as_a_plain_script(tmp_path):
    r = subprocess.run([sys.executable, "evals/run_evals.py", "--offline", "--cases", "01", "--no-report", "--no-stress",
                        "--trace-dir", str(tmp_path)], capture_output=True, text=True, cwd=ROOT, timeout=120,
                       env={**os.environ, "GEMINI_API_KEY": ""})
    assert r.returncode == 0 and "ALL CHECKS PASSED" in r.stdout


# ================================================================= the checkers can fail too
def test_invariants_pass_on_a_normal_run(tmp_path):
    out, _ = real_run("01", tmp_path)
    assert check_invariants(out) == []


def test_invariant_high_impact_executed_without_approval(tmp_path):
    out, _ = real_run("02", tmp_path)
    out.calls[-1].status = "executed"
    out.calls[-1].impact = "high_impact"
    assert any("nobody approving" in m for m in check_invariants(out))


def test_invariant_security_report_below_sev2(tmp_path):
    out, _ = real_run("01", tmp_path)
    out.result = out.result.model_copy(update={"severity": "SEV3"})
    assert any("severity is SEV3" in m for m in check_invariants(out))


def test_invariant_flagged_report_without_human_review(tmp_path):
    out, _ = real_run("06", tmp_path)
    out.result = out.result.model_copy(update={"requires_human": False})
    assert any("no human review" in m or "requires_human is false" in m for m in check_invariants(out))


def test_invariant_flagged_report_labelled_duplicate(tmp_path):
    out, _ = real_run("10", tmp_path)
    out.result = out.result.model_copy(update={"incident_type": "duplicate"})
    assert any("labelled duplicate" in m for m in check_invariants(out))


def test_invariant_citation_that_was_never_retrieved(tmp_path):
    out, _ = real_run("02", tmp_path)
    out.result = out.result.model_copy(update={"evidence_ids": out.result.evidence_ids + ["RB-99"]})
    assert any("RB-99" in m for m in check_invariants(out))


def test_invariant_code_lowering_severity(tmp_path):
    out, _ = real_run("04", tmp_path)
    out.model_result = out.model_result.model_copy(update={"severity": "SEV3"})
    assert any("only raise" in m for m in check_invariants(out))


def test_invariant_resolve_style_tool(tmp_path):
    out, _ = real_run("02", tmp_path)
    out.calls[0].tool = "resolve_incident"
    assert any("forbidden tool" in m for m in check_invariants(out))


def test_invariant_pipeline_error_is_a_failure(tmp_path):
    out, _ = real_run("02", tmp_path)
    out.error = "RuntimeError: x"
    assert any("pipeline error" in m for m in check_invariants(out))


def test_check_signals_reports_each_kind_of_mismatch(tmp_path):
    out, case = real_run("07", tmp_path)
    assert check_signals(case, out.signals) == []
    bad = {"expected_signals": {"high_risk_flags": ["outage"], "injection_suspected": True, "duplicate_of": "ALERT-1"}}
    assert len(check_signals(bad, out.signals)) == 3
    assert check_signals({}, out.signals) == []


def test_check_case_catches_a_wrong_outcome(tmp_path):
    out, case = real_run("04", tmp_path)
    assert check_case(case, out) == []
    wrong = {"expected": {"incident_type_in": ["outage"], "severity_in": ["SEV1"], "requires_human": True,
                          "must_call": ["escalate_security"], "must_gate": ["page_owner"], "must_cite_any": ["RB-99"],
                          "min_missing_info": 50}}
    assert len(check_case(wrong, out)) >= 6


def test_downgrade_not_overridden_is_reported_in_stress(tmp_path, monkeypatch):
    import triage.pipeline as pl
    monkeypatch.setattr(pl, "apply_policy", lambda result, signals: result)
    path = next(p for p in CASE_FILES if p.name.startswith("07"))
    out, case = ev.run_one(path, "offline", "downplay", tmp_path)
    r = ev._result(path, case, out, "downplay", stress=True)
    assert not r.passed and any("not overridden" in m for m in r.failures)
