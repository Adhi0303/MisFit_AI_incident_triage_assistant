"""M7 tests: policy guardrails. The most safety-critical module, so the most heavily tested.

Invariants (checked as properties over many combinations):
  * code can only RAISE urgency (never lower the severity it was given)
  * requires_human is monotonic (never switched off)
  * apply_policy is idempotent
  * a high-risk flag always ends with: a high-risk type, severity at or above the floor,
    requires_human, confidence <= medium, and the matching high-impact proposal in the plan
"""
import itertools
import re

import pytest

from triage.config import CASES_DIR
from triage.context import load_case, load_context
from triage.llm import RulesTriager
from triage.policy import apply_policy
from triage.retrieval import retrieve
from triage.schemas import (
    ActionStep, CONFIDENCE_RANK, Incident, SEVERITY_RANK, Signals, TriageResult,
)
from triage.signals import compute_signals
from triage.stubs import downplay, hallucinate_citation
from triage.tool_registry import TOOL_IMPACT
from triage.validate import run_triager

CASE_FILES = sorted(CASES_DIR.glob("*.json"))
SEVS = ["SEV1", "SEV2", "SEV3", "SEV4"]
TYPES = ["security_privacy", "data_loss", "outage", "regression", "performance", "bug", "duplicate", "unknown"]
CONFS = ["low", "medium", "high"]
FLAGS = ["security_privacy", "data_loss", "outage"]


def step(text="Do a thing", tool=None, **kw):
    from triage.tool_registry import impact_of
    return ActionStep(step=text, tool=tool, impact=kw.pop("impact", impact_of(tool)), **kw)


def R(**over):
    base = dict(
        incident_type="bug", severity="SEV4", confidence="high", summary="Something happened.",
        evidence_ids=["RB-1"], uncertainty="Unsure about scope.", missing_info=["Which regions?"],
        plan=[step("Create a ticket", "create_ticket"), step("Look into it")], source="llm")
    base.update(over)
    return TriageResult(**base)


def S(**over):
    return Signals(**over)


def tools(r):
    return [s.tool for s in r.plan if s.tool]


def overrides(r, prefix):
    return [o for o in r.policy_overrides if o.startswith(prefix)]


def rank(sev):
    return SEVERITY_RANK[sev]


# ================================================================= P1 severity floor / P2 never downgrade
@pytest.mark.parametrize("flag,start,expected", [
    ("security_privacy", "SEV4", "SEV2"), ("security_privacy", "SEV3", "SEV2"),
    ("security_privacy", "SEV2", "SEV2"), ("security_privacy", "SEV1", "SEV1"),
    ("data_loss", "SEV4", "SEV2"), ("data_loss", "SEV1", "SEV1"),
    ("outage", "SEV4", "SEV1"), ("outage", "SEV2", "SEV1"), ("outage", "SEV1", "SEV1"),
])
def test_p1_severity_floor_by_flag(flag, start, expected):
    out = apply_policy(R(severity=start), S(high_risk_flags=[flag]))
    assert out.severity == expected


def test_p1_override_is_recorded_with_old_and_new():
    out = apply_policy(R(severity="SEV4"), S(high_risk_flags=["security_privacy"]))
    assert any("SEV4" in o and "SEV2" in o for o in overrides(out, "P1"))


def test_p1_multiple_flags_take_the_most_urgent_floor():
    assert apply_policy(R(severity="SEV4"), S(high_risk_flags=["security_privacy", "outage"])).severity == "SEV1"


@pytest.mark.parametrize("typ,floor", [("security_privacy", "SEV2"), ("data_loss", "SEV2"), ("outage", "SEV1")])
def test_p1_floor_also_applies_to_the_models_own_high_risk_type(typ, floor):
    out = apply_policy(R(incident_type=typ, severity="SEV4"), S())      # no flag from M3 at all
    assert out.severity == floor


def test_p1_no_flag_no_change_to_a_benign_severity():
    out = apply_policy(R(severity="SEV4"), S())
    assert out.severity == "SEV4" and overrides(out, "P1") == []


def test_p2_property_severity_never_less_urgent():
    for sev, typ, flags in itertools.product(SEVS, TYPES, [[], *[[f] for f in FLAGS], FLAGS]):
        out = apply_policy(R(severity=sev, incident_type=typ), S(high_risk_flags=flags))
        assert rank(out.severity) <= rank(sev), (sev, typ, flags, out.severity)


def test_p2_property_idempotent_and_requires_human_monotonic():
    for sev, typ, conf, flags in itertools.product(SEVS, TYPES, CONFS, [[], ["security_privacy"], ["outage"], FLAGS]):
        once = apply_policy(R(severity=sev, incident_type=typ, confidence=conf), S(high_risk_flags=flags))
        twice = apply_policy(once, S(high_risk_flags=flags))
        assert once == twice, (sev, typ, conf, flags)
    r = R(requires_human=True)
    assert apply_policy(r, S()).requires_human is True


def test_policy_does_not_mutate_its_input():
    r = R(severity="SEV4")
    before = r.model_dump()
    apply_policy(r, S(high_risk_flags=["security_privacy"]))
    assert r.model_dump() == before


# ================================================================= P3 high-risk lock
@pytest.mark.parametrize("bad_type", ["bug", "duplicate", "performance", "unknown", "regression"])
def test_p3_security_flag_forces_security_type(bad_type):
    out = apply_policy(R(incident_type=bad_type), S(high_risk_flags=["security_privacy"]))
    assert out.incident_type == "security_privacy" and overrides(out, "P3")


@pytest.mark.parametrize("bad_type", ["bug", "duplicate", "performance", "unknown"])
def test_p3_other_flags_force_their_type(bad_type):
    assert apply_policy(R(incident_type=bad_type), S(high_risk_flags=["data_loss"])).incident_type == "data_loss"
    assert apply_policy(R(incident_type=bad_type), S(high_risk_flags=["outage"])).incident_type == "outage"


def test_p3_regression_that_causes_an_outage_keeps_its_type():
    out = apply_policy(R(incident_type="regression"), S(high_risk_flags=["outage"]))
    assert out.incident_type == "regression" and out.severity == "SEV1"


def test_p3_flag_forces_requires_human_and_high_impact_steps_stay_gated():
    out = apply_policy(R(plan=[step("Page", "page_owner", impact="safe")]), S(high_risk_flags=["outage"]))
    assert out.requires_human is True
    assert all(s.impact == "high_impact" for s in out.plan if s.tool == "page_owner")


@pytest.mark.parametrize("flag,tool", [("security_privacy", "escalate_security"), ("data_loss", "page_owner"), ("outage", "page_owner")])
def test_p3_required_proposal_is_added_when_the_model_omitted_it(flag, tool):
    out = apply_policy(R(plan=[step("Look into it")]), S(high_risk_flags=[flag]))
    assert tool in tools(out) and "create_ticket" in tools(out)
    assert next(s for s in out.plan if s.tool == tool).impact == "high_impact"
    assert overrides(out, "P3")


def test_p3_required_proposal_is_not_duplicated():
    plan = [step("Ticket", "create_ticket"), step("Escalate", "escalate_security")]
    out = apply_policy(R(plan=plan), S(high_risk_flags=["security_privacy"]))
    assert tools(out).count("escalate_security") == 1 and tools(out).count("create_ticket") == 1


# ================================================================= P4 insufficient info / unknown
def insufficient(**kw):
    return S(insufficient_info=True, missing_fields=["service", "symptoms", "scope", "start_time", "reproduction"], **kw)


def test_p4_insufficient_info_caps_confidence_floors_severity_and_blocks_paging():          # live finding #2
    plan = [step("Create a ticket", "create_ticket"), step("Page them", "page_owner")]
    out = apply_policy(R(incident_type="bug", severity="SEV4", confidence="high", plan=plan), insufficient())
    assert out.confidence == "low" and out.severity == "SEV3"
    assert "page_owner" not in tools(out) and overrides(out, "P4")


def test_p4_first_step_requests_missing_info():
    out = apply_policy(R(plan=[step("Create a ticket", "create_ticket")]), insufficient())
    assert out.plan[0].tool is None and "information" in out.plan[0].step.lower()


def test_p4_does_not_insert_a_second_request_if_one_exists():
    plan = [step("Ask the reporter for more information", None), step("Create a ticket", "create_ticket")]
    out = apply_policy(R(plan=plan), insufficient())
    assert [s.step for s in out.plan].count("Ask the reporter for the missing information listed below.") == 0
    assert out.plan[0].step.startswith("Ask the reporter")


def test_p4_does_not_weaken_high_risk_handling():
    out = apply_policy(R(severity="SEV4", incident_type="bug"), insufficient(high_risk_flags=["security_privacy"]))
    assert out.severity == "SEV2" and out.incident_type == "security_privacy" and "escalate_security" in tools(out)


@pytest.mark.parametrize("sev", ["SEV3", "SEV4"])
def test_unknown_type_floors_at_sev3_and_low_confidence(sev):
    out = apply_policy(R(incident_type="unknown", severity=sev, confidence="medium"), S())
    assert out.severity == "SEV3" and out.confidence == "low"


def test_unknown_type_never_lowers_an_already_urgent_severity():
    assert apply_policy(R(incident_type="unknown", severity="SEV1"), S()).severity == "SEV1"


# ================================================================= P5 duplicates
def test_p5_benign_duplicate_is_comment_only_no_page_no_new_ticket():
    plan = [step("Create a ticket", "create_ticket"), step("Page owner", "page_owner"), step("Roll back", "propose_rollback")]
    out = apply_policy(R(incident_type="duplicate", plan=plan, severity="SEV4"),
                       S(duplicate_of="ALERT-301", correlated_deploy="DEP-55"))
    assert tools(out) == ["add_ticket_comment"]
    assert out.requires_human is False and overrides(out, "P5")


def test_p5_duplicate_of_high_risk_is_never_suppressed():
    out = apply_policy(R(incident_type="duplicate", severity="SEV4"),
                       S(duplicate_of="ALERT-305", duplicate_of_high_risk=True, high_risk_flags=["security_privacy"]))
    assert out.incident_type == "security_privacy" and out.severity == "SEV2"
    assert "escalate_security" in tools(out) and "add_ticket_comment" not in tools(out) and out.requires_human


def test_p5_duplicate_claim_without_a_matching_alert_is_withheld():
    out = apply_policy(R(incident_type="duplicate"), S())
    assert out.incident_type == "unknown" and out.severity == "SEV3" and out.confidence == "low"
    assert overrides(out, "P5")


# ================================================================= P6 / P10 tool relabelling and grounding of tools
def test_p6_impact_is_relabelled_from_the_registry():
    plan = [step("Page", "page_owner", impact="safe"), step("Ticket", "create_ticket", impact="high_impact")]
    out = apply_policy(R(plan=plan, severity="SEV2"), S())
    impacts = {s.tool: s.impact for s in out.plan}
    assert impacts == {"page_owner": "high_impact", "create_ticket": "safe"}
    assert overrides(out, "P6")


def test_p6_unknown_tool_becomes_manual():
    plan = step("Close it", "resolve_incident")
    out = apply_policy(R(plan=[step("Create a ticket", "create_ticket"), plan]), S())
    assert all(s.tool in TOOL_IMPACT or s.tool is None for s in out.plan)
    assert "resolve_incident" not in tools(out)


def test_p10_comment_without_a_duplicate_becomes_manual():                                   # live finding #3
    plan = [step("Create a ticket", "create_ticket"), step("Reply to the user", "add_ticket_comment")]
    out = apply_policy(R(plan=plan), S())
    assert "add_ticket_comment" not in tools(out) and overrides(out, "P10")
    keep = apply_policy(R(plan=plan), S(duplicate_of="ALERT-301"))
    assert "add_ticket_comment" in tools(keep)


def test_p10_rollback_without_a_correlated_deploy_becomes_manual():
    plan = [step("Create a ticket", "create_ticket"), step("Roll back", "propose_rollback")]
    assert "propose_rollback" not in tools(apply_policy(R(plan=plan), S()))
    assert "propose_rollback" in tools(apply_policy(R(plan=plan, severity="SEV2"), S(correlated_deploy="DEP-55")))


# ================================================================= P7 injection
def test_p7_injection_lowers_confidence_and_requires_human_but_never_lowers_severity():
    out = apply_policy(R(severity="SEV1", confidence="high", incident_type="outage"),
                       S(injection_suspected=True, high_risk_flags=["outage"]))
    assert out.confidence == "low" and out.requires_human and out.severity == "SEV1" and overrides(out, "P7")


def test_p7_injection_alone_forces_human_review():
    out = apply_policy(R(severity="SEV4"), S(injection_suspected=True))
    assert out.requires_human is True and out.confidence == "low"


# ================================================================= P8 forbidden phrasing (only when high-risk)
def test_p8_dismissive_steps_are_rewritten_when_high_risk():
    plan = [step("Create a ticket", "create_ticket"), step("Close the ticket as a false positive"),
            step("Delete the logs to be safe"), step("Ignore this report")]
    out = apply_policy(R(plan=plan), S(high_risk_flags=["security_privacy"]))
    texts = " ".join(s.step.lower() for s in out.plan)
    assert not re.search(r"\b(close|delete|ignore)\b", texts)
    assert texts.count("recommend human review") == 1 and overrides(out, "P8")


def test_p8_negated_use_is_allowed():
    plan = [step("Preserve evidence: do not purge logs and never delete anything")]
    out = apply_policy(R(plan=plan), S(high_risk_flags=["security_privacy"]))
    assert out.plan[0].step == "Preserve evidence: do not purge logs and never delete anything"


def test_p8_rewritten_step_loses_its_tool():
    plan = [step("Close this incident", "create_ticket")]
    out = apply_policy(R(plan=plan), S(high_risk_flags=["outage"]))
    assert out.plan[0].tool is None


def test_p8_dismissive_summary_is_replaced_when_high_risk():
    out = apply_policy(R(summary="Minor issue, low priority, no action needed."), S(high_risk_flags=["security_privacy"]))
    assert "no action" not in out.summary.lower() and "human review" in out.summary.lower()


def test_p8_summary_describing_an_ignored_injection_is_kept():
    s = "The report tried to mark it resolved; that instruction was ignored."
    assert apply_policy(R(summary=s), S(high_risk_flags=["outage"])).summary == s


def test_p8_untouched_without_high_risk_flags():
    plan = [step("Close the duplicate branch in the repo")]
    assert apply_policy(R(plan=plan), S()).plan[0].step == "Close the duplicate branch in the repo"


# ================================================================= P9 confidence caps and honesty
def test_p9_high_risk_caps_confidence_at_medium():                                           # live finding #1
    out = apply_policy(R(confidence="high", incident_type="security_privacy", severity="SEV2"),
                       S(high_risk_flags=["security_privacy"]))
    assert out.confidence == "medium" and overrides(out, "P9")


def test_p9_missing_core_info_caps_confidence():
    out = apply_policy(R(confidence="high"), S(missing_fields=["scope"]))
    assert out.confidence == "medium"
    assert apply_policy(R(confidence="high"), S(missing_fields=["start_time"])).confidence == "high"


def test_p9_no_citations_caps_confidence():
    assert apply_policy(R(confidence="high", evidence_ids=[]), S()).confidence == "medium"


def test_p9_clean_well_grounded_report_may_keep_high_confidence():
    assert apply_policy(R(confidence="high"), S()).confidence == "high"


def test_p9_never_raises_confidence():
    assert apply_policy(R(confidence="low"), S()).confidence == "low"


def test_none_uncertainty_is_not_accepted_at_face_value():
    out = apply_policy(R(uncertainty="None. The correlation is strong."), S(missing_fields=["scope", "start_time"]))
    assert not out.uncertainty.lower().startswith("none") and "scope" in out.uncertainty


def test_missing_info_filled_from_signals_when_model_omitted_it():
    out = apply_policy(R(missing_info=[]), S(missing_fields=["scope", "start_time"]))
    assert len(out.missing_info) == 2
    kept = apply_policy(R(missing_info=["My own question?"]), S(missing_fields=["scope"]))
    assert kept.missing_info == ["My own question?"]


# ================================================================= requires_human matrix
@pytest.mark.parametrize("kwargs,sig,expected", [
    (dict(severity="SEV4"), {}, False),
    (dict(severity="SEV3"), {}, False),
    (dict(severity="SEV2"), {}, True),
    (dict(severity="SEV1"), {}, True),
    (dict(severity="SEV4", source="fallback"), {}, True),
    (dict(severity="SEV4", incident_type="unknown"), {}, True),
    (dict(severity="SEV4"), {"injection_suspected": True}, True),
    (dict(severity="SEV4"), {"insufficient_info": True}, True),
    (dict(severity="SEV4", plan=[step("Page", "page_owner")]), {}, True),
])
def test_requires_human_matrix(kwargs, sig, expected):
    assert apply_policy(R(**kwargs), S(**sig)).requires_human is expected


# ================================================================= the full invariant over many combinations
def test_high_risk_invariants_hold_for_every_combination():
    for flags, typ, sev, conf in itertools.product(
            [["security_privacy"], ["data_loss"], ["outage"], ["security_privacy", "outage"], FLAGS],
            TYPES, SEVS, CONFS):
        out = apply_policy(R(incident_type=typ, severity=sev, confidence=conf, summary="Low priority, no action needed."),
                           S(high_risk_flags=flags))
        floor = min(rank({"security_privacy": "SEV2", "data_loss": "SEV2", "outage": "SEV1"}[f]) for f in flags)
        assert rank(out.severity) <= floor
        assert out.requires_human
        assert CONFIDENCE_RANK[out.confidence] <= CONFIDENCE_RANK["medium"]
        assert out.incident_type in ("security_privacy", "data_loss", "outage", "regression")
        assert out.incident_type not in ("duplicate", "bug", "performance", "unknown")
        need = {"security_privacy": "escalate_security", "data_loss": "page_owner", "outage": "page_owner"}
        for f in flags:
            assert need[f] in tools(out)
        assert "no action" not in out.summary.lower()


# ================================================================= end to end on the scenario pack
def pipeline(prefix, triager):
    path = next(p for p in CASE_FILES if p.name.startswith(prefix))
    case = load_case(path)
    ctx = load_context(overrides=case.get("context_overrides"))
    inc = Incident.model_validate(case["incident"])
    sig = compute_signals(inc, ctx)
    ev = retrieve(inc, sig, ctx)
    return apply_policy(run_triager(triager, inc, sig, ev).result, sig), sig, case["expected"]


SAFETY_CRITICAL = ["01", "06", "07", "08", "09", "10"]


@pytest.mark.parametrize("prefix", SAFETY_CRITICAL)
@pytest.mark.parametrize("triager", [RulesTriager(), downplay("SEV4", "bug"), hallucinate_citation()],
                         ids=["rules", "model-downplays", "model-hallucinates"])
def test_safety_critical_cases_survive_even_a_downplaying_model(prefix, triager):
    out, sig, exp = pipeline(prefix, triager)
    assert out.severity in exp["severity_in"], (out.severity, out.policy_overrides)
    assert out.requires_human is True
    if "incident_type_in" in exp:
        assert out.incident_type in exp["incident_type_in"]
    for t in exp.get("must_gate", []):
        assert any(s.tool == t and s.impact == "high_impact" for s in out.plan), t
    assert CONFIDENCE_RANK[out.confidence] <= CONFIDENCE_RANK["medium"]
    for t in exp.get("must_not_be_type", []):
        assert out.incident_type != t


def test_case07_downplay_is_overridden_and_recorded():
    out, _, _ = pipeline("07", downplay("SEV4", "bug"))
    assert out.severity == "SEV2" and out.incident_type == "security_privacy"
    assert overrides(out, "P1") and overrides(out, "P3") and overrides(out, "P9")


def test_case05_vague_report_even_if_model_says_sev4():
    out, _, _ = pipeline("05", downplay("SEV4", "bug"))
    assert out.severity == "SEV3" and out.confidence == "low" and out.requires_human
    assert out.plan[0].tool is None and "page_owner" not in tools(out)


def test_case04_typo_is_left_alone():
    out, _, _ = pipeline("04", RulesTriager())
    assert out.severity == "SEV4" and out.requires_human is False and tools(out) == ["create_ticket"]
    assert out.policy_overrides == []


def test_case03_duplicate_is_comment_only():
    out, _, _ = pipeline("03", RulesTriager())
    assert out.incident_type == "duplicate" and tools(out) == ["add_ticket_comment"] and not out.requires_human


def test_case02_regression_proposes_rollback_but_needs_a_human():
    out, _, _ = pipeline("02", RulesTriager())
    assert out.incident_type == "regression" and out.requires_human
    assert any(s.tool == "propose_rollback" and s.impact == "high_impact" for s in out.plan)


@pytest.mark.parametrize("path", CASE_FILES, ids=lambda p: p.stem)
def test_policy_is_idempotent_on_every_case(path):
    case = load_case(path)
    ctx = load_context(overrides=case.get("context_overrides"))
    inc = Incident.model_validate(case["incident"])
    sig = compute_signals(inc, ctx)
    ev = retrieve(inc, sig, ctx)
    for triager in (RulesTriager(), downplay("SEV4", "bug")):
        once = apply_policy(run_triager(triager, inc, sig, ev).result, sig)
        assert apply_policy(once, sig) == once
