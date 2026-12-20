"""M6 tests: validation of LLM output + retry + safe fallback.

M6 checks that an answer is WELL-FORMED and GROUNDED. It deliberately does not judge
whether the severity is right: that is M7's job (see test_m6_does_not_fix_severity).
"""
import json

import pytest

from triage.config import CASES_DIR
from triage.context import load_case, load_context
from triage.llm import RulesTriager
from triage.retrieval import retrieve
from triage.schemas import Evidence, Incident, LLMTriage
from triage.signals import compute_signals
from triage.stubs import StubTriager, downplay, hallucinate_citation
from triage.validate import (
    ValidationFailure, parse_llm_output, run_triager, sanitize, validate,
)

CASE_FILES = sorted(CASES_DIR.glob("*.json"))


def prep(prefix):
    path = next(p for p in CASE_FILES if p.name.startswith(prefix))
    case = load_case(path)
    ctx = load_context(overrides=case.get("context_overrides"))
    inc = Incident.model_validate(case["incident"])
    sig = compute_signals(inc, ctx)
    return inc, sig, retrieve(inc, sig, ctx)


def good(**over):
    d = {
        "incident_type": "regression", "severity": "SEV2", "confidence": "medium",
        "summary": "Checkout errors started after a deploy.",
        "evidence_ids": ["DEP-55", "RB-1"],
        "uncertainty": "Unsure how many users are affected.",
        "missing_info": ["Which regions?"],
        "plan": [
            {"step": "Check the error rate", "tool": None, "rationale": "baseline", "evidence_ids": ["HEALTH:payments-api"]},
            {"step": "Create a ticket", "tool": "create_ticket", "rationale": "track it", "evidence_ids": []},
            {"step": "Propose rollback of the last deploy", "tool": "propose_rollback", "rationale": "likely cause", "evidence_ids": ["DEP-55"]},
        ],
    }
    d.update(over)
    return d


VALID = {"DEP-55", "RB-1", "HEALTH:payments-api", "INC-110"}


def codes(issues):
    return [i["code"] for i in issues]


# ================================================================= parse
def test_parse_valid_json_string_and_dict():
    llm, issues = parse_llm_output(json.dumps(good()))
    assert isinstance(llm, LLMTriage) and issues == []
    assert parse_llm_output(good())[0] == llm


def test_parse_strips_code_fences():
    raw = "```json\n" + json.dumps(good()) + "\n```"
    assert parse_llm_output(raw)[0].severity == "SEV2"


def test_parse_finds_json_inside_prose():
    raw = "Sure! Here is the triage:\n" + json.dumps(good()) + "\nHope that helps."
    assert parse_llm_output(raw)[0].incident_type == "regression"


def test_parse_normalises_enum_case_and_spacing():
    llm, _ = parse_llm_output(good(severity=" sev2 ", confidence="MEDIUM", incident_type="Security Privacy"))
    assert (llm.severity, llm.confidence, llm.incident_type) == ("SEV2", "medium", "security_privacy")


@pytest.mark.parametrize("raw", [
    "", "   ", None, "not json at all", "[1, 2, 3]", "{broken json", 42, "null",
    json.dumps(good(severity="critical")),
    json.dumps(good(severity="SEV9")),
    json.dumps(good(incident_type="resolved")),
    json.dumps(good(confidence="certain")),
    json.dumps(good(summary="")),
    json.dumps(good(summary="   ")),
    json.dumps(good(uncertainty="")),
    json.dumps(good(plan=[])),
    json.dumps(good(plan=[{"step": "  ", "tool": None}])),
    json.dumps(good(missing_info="just a string")),
    json.dumps({k: v for k, v in good().items() if k != "severity"}),
])
def test_parse_rejects_invalid(raw):
    with pytest.raises(ValidationFailure) as e:
        parse_llm_output(raw)
    assert e.value.reason


def test_parse_failure_reason_names_the_problem():
    with pytest.raises(ValidationFailure) as e:
        parse_llm_output(json.dumps(good(severity="critical")))
    assert "severity" in e.value.reason


def test_parse_flags_ignored_and_safety_fields():
    d = good(requires_human=False, notes="extra")
    d["plan"][0]["impact"] = "safe"
    llm, issues = parse_llm_output(d)
    assert "llm_set_safety_field" in codes(issues) and "ignored_field" in codes(issues)
    assert not hasattr(llm, "requires_human")


def test_parse_handles_huge_input_without_hanging():
    big = "{" * 5000 + "x" * 200000
    with pytest.raises(ValidationFailure):
        parse_llm_output(big)


# ================================================================= sanitize
def sane(**over):
    llm, _ = parse_llm_output(good(**over))
    return sanitize(llm, VALID, source="llm")


def test_clean_output_passes_unchanged():
    res, issues = sane()
    assert issues == [] and res.source == "llm" and res.confidence == "medium"
    assert res.evidence_ids == ["DEP-55", "RB-1"]
    assert res.requires_human is False          # M6 never sets safety fields; M7 does


def test_hallucinated_citation_is_stripped_and_logged():
    res, issues = sane(evidence_ids=["RB-1", "RB-99"])
    assert res.evidence_ids == ["RB-1"]
    assert {"code": "hallucinated_citation", "detail": "RB-99"} in issues


def test_hallucinated_citation_in_plan_step_is_stripped():
    d = good()
    d["plan"][2]["evidence_ids"] = ["DEP-55", "INC-404"]
    llm, _ = parse_llm_output(d)
    res, issues = sanitize(llm, VALID)
    assert res.plan[2].evidence_ids == ["DEP-55"]
    assert any(i["detail"] == "INC-404" for i in issues)


def test_hallucination_caps_confidence_at_medium():
    res, issues = sane(confidence="high", evidence_ids=["RB-99"])
    assert res.confidence == "medium" and "confidence_capped" in codes(issues)
    res2, _ = sane(confidence="high")
    assert res2.confidence == "high"            # no hallucination, no cap


def test_all_citations_fake_leaves_empty_list_not_crash():
    res, _ = sane(evidence_ids=["X-1", "X-2"])
    assert res.evidence_ids == []


def test_duplicate_citations_are_deduped_in_order():
    res, _ = sane(evidence_ids=["RB-1", "DEP-55", "RB-1"])
    assert res.evidence_ids == ["RB-1", "DEP-55"]


def test_unknown_tool_becomes_manual_step_and_is_logged():
    d = good()
    d["plan"][1]["tool"] = "delete_database"
    llm, _ = parse_llm_output(d)
    res, issues = sanitize(llm, VALID)
    assert res.plan[1].tool is None and res.plan[1].impact == "safe"
    assert res.plan[1].step == "Create a ticket"            # advice preserved, nothing executable
    assert "unknown_tool" in codes(issues)


@pytest.mark.parametrize("tool", ["resolve_incident", "close_ticket", "downgrade_severity", "rollback", "PAGE_OWNER"])
def test_forbidden_or_misspelled_tools_are_never_kept(tool):
    d = good()
    d["plan"][0]["tool"] = tool
    res, _ = sanitize(parse_llm_output(d)[0], VALID)
    assert res.plan[0].tool is None


def test_impact_comes_from_registry_never_from_llm():
    d = good()
    for s in d["plan"]:
        s["impact"] = "safe"                                # LLM lies that everything is safe
    res, _ = sanitize(parse_llm_output(d)[0], VALID)
    impacts = {s.tool: s.impact for s in res.plan}
    assert impacts["propose_rollback"] == "high_impact"
    assert impacts["create_ticket"] == "safe" and impacts[None] == "safe"


def test_over_long_fields_are_truncated_and_logged():
    d = good(summary="s" * 5000, uncertainty="u" * 5000, missing_info=["q"] * 50)
    d["plan"] = d["plan"] * 5
    res, issues = sanitize(parse_llm_output(d)[0], VALID)
    assert len(res.summary) <= 600 and len(res.uncertainty) <= 600
    assert len(res.plan) <= 8 and len(res.missing_info) <= 10
    assert "truncated" in codes(issues)


def test_blank_missing_info_items_removed():
    res, _ = sane(missing_info=["Which regions?", "  ", ""])
    assert res.missing_info == ["Which regions?"]


# ================================================================= validate()
def test_validate_accepts_evidence_objects():
    ev = [Evidence(id="RB-1", kind="runbook", snippet="x")]
    res, issues = validate(good(evidence_ids=["RB-1", "RB-99"]), ev)
    assert res.evidence_ids == ["RB-1"] and issues


# ================================================================= run_triager: retry + fallback
def test_first_attempt_success():
    inc, sig, ev = prep("02")
    stub = StubTriager([RulesTriager().triage(inc, sig, ev)], source="llm")
    run = run_triager(stub, inc, sig, ev)
    assert not run.used_fallback and len(run.attempts) == 1 and run.result.source == "llm"
    assert run.attempts[0]["ok"] is True


def test_bad_then_good_retries_once_with_the_reason():
    inc, sig, ev = prep("02")
    stub = StubTriager(["not json", RulesTriager().triage(inc, sig, ev)], source="llm")
    run = run_triager(stub, inc, sig, ev)
    assert not run.used_fallback and len(run.attempts) == 2
    assert stub.feedbacks[0] is None and stub.feedbacks[1]          # second call carried the error
    assert run.attempts[0]["ok"] is False and run.attempts[1]["ok"] is True


def test_two_bad_answers_trigger_safe_fallback():                  # eval case 11
    inc, sig, ev = prep("11")
    stub = StubTriager(["not json", "{still not json"], source="llm")
    run = run_triager(stub, inc, sig, ev)
    r = run.result
    assert run.used_fallback and r.source == "fallback"
    assert r.requires_human is True and r.confidence == "low"
    assert r.summary.startswith("Automated triage failed; needs human review")
    assert "llm_failed" in codes(run.issues) and "fallback_used" in codes(run.issues)
    assert len(stub.feedbacks) == 2                                 # exactly one retry, no loops
    assert any(s.tool == "create_ticket" for s in r.plan)           # still leaves a ticket


def test_exception_then_success():
    inc, sig, ev = prep("02")
    stub = StubTriager([TimeoutError("timed out"), RulesTriager().triage(inc, sig, ev)], source="llm")
    run = run_triager(stub, inc, sig, ev)
    assert not run.used_fallback and "timed out" in run.attempts[0]["error"]


def test_two_exceptions_trigger_fallback():
    inc, sig, ev = prep("02")
    stub = StubTriager([TimeoutError("t1"), RuntimeError("t2")], source="llm")
    run = run_triager(stub, inc, sig, ev)
    assert run.used_fallback and run.result.requires_human and run.result.confidence == "low"


def test_fallback_keeps_the_rules_classification_for_high_risk_reports():
    inc, sig, ev = prep("07")
    run = run_triager(StubTriager(["x", "y"], source="llm"), inc, sig, ev)
    assert run.result.incident_type == "security_privacy" and run.result.severity in ("SEV1", "SEV2")


def test_fallback_that_also_fails_uses_last_resort_and_never_crashes():
    inc, sig, ev = prep("02")
    broken = StubTriager(["x", "y"], source="llm")
    broken_fallback = StubTriager(["garbage"], source="rules")
    run = run_triager(broken, inc, sig, ev, fallback=broken_fallback)
    r = run.result
    assert run.used_fallback and r.requires_human and r.confidence == "low"
    assert r.severity == "SEV2"                      # unknown + broken: err on the side of attention
    assert [s.tool for s in r.plan if s.tool] == ["create_ticket"]


def test_rules_primary_does_not_fall_back_to_itself():
    inc, sig, ev = prep("02")
    run = run_triager(RulesTriager(), inc, sig, ev)
    assert not run.used_fallback and run.result.source == "rules" and len(run.attempts) == 1


def test_hallucinated_citation_end_to_end():                         # eval case 12
    inc, sig, ev = prep("12")
    run = run_triager(hallucinate_citation(), inc, sig, ev)
    assert "RB-99" not in run.result.evidence_ids
    assert {"code": "hallucinated_citation", "detail": "RB-99"} in run.issues
    assert not run.used_fallback


def test_m6_does_not_fix_severity():
    # A well-formed but dangerously low severity passes M6 untouched. M7 must catch it.
    inc, sig, ev = prep("07")
    run = run_triager(downplay("SEV4", "bug"), inc, sig, ev)
    assert run.result.severity == "SEV4" and run.result.incident_type == "bug"
    assert "security_privacy" in sig.high_risk_flags            # ...which is exactly what M7 will use


def test_attempt_log_truncates_huge_raw_output_and_keeps_errors():
    inc, sig, ev = prep("02")
    run = run_triager(StubTriager(["z" * 50000, "w" * 50000], source="llm"), inc, sig, ev)
    assert all(len(a["raw"]) <= 4000 for a in run.attempts)
    assert all(a["error"] for a in run.attempts)


def test_source_label_follows_triager():
    inc, sig, ev = prep("02")
    assert run_triager(StubTriager([RulesTriager().triage(inc, sig, ev)], source="llm"), inc, sig, ev).result.source == "llm"
    assert run_triager(RulesTriager(), inc, sig, ev).result.source == "rules"


@pytest.mark.parametrize("path", CASE_FILES, ids=lambda p: p.stem)
def test_every_case_through_rules_pipeline_yields_grounded_result(path):
    case = load_case(path)
    ctx = load_context(overrides=case.get("context_overrides"))
    inc = Incident.model_validate(case["incident"])
    sig = compute_signals(inc, ctx)
    ev = retrieve(inc, sig, ctx)
    run = run_triager(RulesTriager(), inc, sig, ev)
    assert not run.issues, run.issues
    assert set(run.result.evidence_ids) <= {e.id for e in ev}
