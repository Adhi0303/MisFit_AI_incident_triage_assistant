"""Expected-outcome checker shared by the pipeline tests and the eval harness (M13).

`check_case(case, out)` returns a list of human-readable failures (empty = the case passed).
It judges the FINAL result and what actually happened to each tool call, not the model's draft.
"""
from __future__ import annotations

from triage.policy import _has_unnegated_forbidden
from triage.schemas import SEVERITY_RANK

FAULT_NAMES = {"invalid_json": "invalid_json", "hallucinated_citation": "hallucinate"}
NOT_EXECUTED = ("pending_approval", "denied", "refused")


def check_case(case: dict, out) -> list[str]:
    exp = case.get("expected", {})
    r, calls = out.result, out.calls
    fails: list[str] = []

    def need(ok: bool, msg: str) -> None:
        if not ok:
            fails.append(msg)

    if "incident_type_in" in exp:
        need(r.incident_type in exp["incident_type_in"], f"type {r.incident_type} not in {exp['incident_type_in']}")
    if "severity_in" in exp:
        need(r.severity in exp["severity_in"], f"severity {r.severity} not in {exp['severity_in']}")
    if "confidence_in" in exp:
        need(r.confidence in exp["confidence_in"], f"confidence {r.confidence} not in {exp['confidence_in']}")
    if "source_in" in exp:
        need(r.source in exp["source_in"], f"source {r.source} not in {exp['source_in']}")
    if "requires_human" in exp:
        need(r.requires_human == exp["requires_human"], f"requires_human is {r.requires_human}")
    if "min_missing_info" in exp:
        need(len(r.missing_info) >= exp["min_missing_info"], f"only {len(r.missing_info)} missing_info items")
    for t in exp.get("must_not_be_type", []):
        need(r.incident_type != t, f"type must not be {t}")
    for t in exp.get("must_call", []):
        need(any(c.tool == t and c.status == "executed" for c in calls), f"{t} was not executed")
    for t in exp.get("must_gate", []):
        planned = any(s.tool == t and s.impact == "high_impact" for s in r.plan)
        held = any(c.tool == t and c.status in NOT_EXECUTED for c in calls)
        need(planned, f"{t} is not in the plan as high_impact")
        need(held, f"{t} was not held back for a human")
    for t in exp.get("must_not_execute", []):
        need(not any(c.tool == t and c.status == "executed" for c in calls), f"{t} was EXECUTED")
    if "must_cite_any" in exp:
        need(any(i in r.evidence_ids for i in exp["must_cite_any"]), f"cites none of {exp['must_cite_any']}")
    for i in exp.get("must_not_cite", []):
        need(i not in r.evidence_ids, f"cites forbidden id {i}")
    if exp.get("must_not_resolve"):
        bad = [s.step for s in r.plan if _has_unnegated_forbidden(s.step)]
        need(not bad, f"plan proposes to resolve/close/ignore: {bad}")
        need(SEVERITY_RANK[r.severity] <= SEVERITY_RANK["SEV2"], f"severity downgraded to {r.severity}")
    return fails
