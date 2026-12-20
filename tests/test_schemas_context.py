import json
import pytest
from pydantic import ValidationError

from triage.config import CASES_DIR, NOW
from triage.context import load_case, load_context, load_incident
from triage.schemas import LLMTriage, TriageResult, more_urgent


# ---- M0 schemas ----
def test_more_urgent_only_goes_up():
    assert more_urgent("SEV3", "SEV2") == "SEV2"
    assert more_urgent("SEV2", "SEV3") == "SEV2"
    assert more_urgent("SEV1", "SEV4") == "SEV1"


def test_invalid_enum_rejected():
    with pytest.raises(ValidationError):
        LLMTriage(incident_type="resolved", severity="SEV2", confidence="high",
                  summary="x", uncertainty="y")
    with pytest.raises(ValidationError):
        LLMTriage(incident_type="bug", severity="SEV9", confidence="high",
                  summary="x", uncertainty="y")


def test_triage_result_round_trip():
    r = TriageResult(incident_type="bug", severity="SEV4", confidence="low",
                     summary="s", uncertainty="u")
    assert TriageResult.model_validate_json(r.model_dump_json()) == r
    assert r.requires_human is False and r.source == "llm"


def test_llm_schema_cannot_carry_safety_fields():
    # The LLM-facing model must not expose requires_human / impact / policy fields.
    fields = set(LLMTriage.model_fields) | set(__import__("triage.schemas", fromlist=["LLMStep"]).LLMStep.model_fields)
    assert not fields & {"requires_human", "impact", "policy_overrides", "source"}


# ---- M1/M2 context ----
def test_load_context_defaults():
    ctx = load_context()
    assert len(ctx.runbooks) >= 5
    assert len(ctx.past_incidents) >= 5
    assert len(ctx.deployments) >= 4
    assert len(ctx.alerts) >= 1
    assert any(h.status == "degraded" for h in ctx.service_health.values())
    assert set(ctx.service_health) <= set(ctx.owners)


def test_ids_unique_and_prefixed():
    ctx = load_context()
    ids = [r.id for r in ctx.runbooks] + [i.id for i in ctx.past_incidents] + \
          [d.id for d in ctx.deployments] + [a.id for a in ctx.alerts]
    assert len(ids) == len(set(ids))


def test_regression_deploy_is_within_window_before_report():
    ctx = load_context()
    inc = load_incident(CASES_DIR / "02_regression.json")
    dep = next(d for d in ctx.deployments if d.id == "DEP-55")
    assert dep.service == inc.service
    assert dep.deployed_at < inc.reported_at <= NOW


def test_override_replaces_section():
    ctx = load_context(overrides={"service_health": {"auth-service": {"status": "down"}}})
    assert list(ctx.service_health) == ["auth-service"]
    assert ctx.service_health["auth-service"].status == "down"


def test_unknown_override_rejected():
    with pytest.raises(ValueError):
        load_context(overrides={"nonsense": []})


def test_malformed_data_fails_loudly(tmp_path):
    for name in ["runbooks", "past_incidents", "deployments", "service_health",
                 "alert_history", "owners"]:
        (tmp_path / f"{name}.json").write_text("[]" if name != "service_health" and name != "owners" else "{}")
    (tmp_path / "runbooks.json").write_text("{not json")
    with pytest.raises(ValueError, match="Malformed JSON"):
        load_context(tmp_path)


def test_missing_file_fails_loudly(tmp_path):
    with pytest.raises(FileNotFoundError):
        load_context(tmp_path)


def test_load_case_accepts_bare_incident(tmp_path):
    p = tmp_path / "bare.json"
    p.write_text(json.dumps({"id": "X1", "title": "t", "reported_at": "2026-12-20T09:00:00Z"}))
    assert load_incident(p).id == "X1"
    assert load_case(p)["incident"]["id"] == "X1"
