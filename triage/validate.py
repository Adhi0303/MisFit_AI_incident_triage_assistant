"""M6: validate what the LLM returned, retry once, and fall back safely.

M6 checks that an answer is WELL-FORMED and GROUNDED:
  1. parses as JSON and matches the schema (enums, required fields, non-empty text/plan)
  2. every cited evidence ID exists in what M4 retrieved (hallucinated citations are stripped)
  3. every tool exists in the registry (unknown tools become manual steps, never executed)
  4. impact labels come from the registry, never from the model
It deliberately does NOT judge whether the severity is right. A well-formed but dangerously low
severity passes M6; M7 (policy) is what raises it.

On failure: one retry that tells the model exactly what was wrong; then a safe fallback to the
rules triager marked low-confidence + human review. The pipeline never crashes and never guesses.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Iterable, Optional

from pydantic import ValidationError

from .llm import RulesTriager, Triager
from .schemas import ActionStep, Evidence, Incident, LLMStep, LLMTriage, Signals, TriageResult
from .tool_registry import TOOL_IMPACT, impact_of

MAX_RAW_CHARS = 200_000
MAX_JSON_START_TRIES = 20
LOG_RAW_CHARS = 4000
SUMMARY_MAX, UNCERTAINTY_MAX, STEP_MAX, RATIONALE_MAX, MISSING_ITEM_MAX = 600, 600, 300, 300, 200
PLAN_MAX, MISSING_MAX = 8, 10
FALLBACK_PREFIX = "Automated triage failed; needs human review."
SAFETY_FIELDS = {"requires_human", "impact", "policy_overrides", "source", "status", "approved", "approval"}

Issue = dict  # {"code": str, "detail": str}
_DEFAULT = object()


class ValidationFailure(Exception):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def _issue(code: str, detail: str = "") -> Issue:
    return {"code": code, "detail": detail}


# ================================================================= parsing
def _extract_json_object(text: str) -> dict:
    text = text.strip()
    fenced = re.match(r"^```(?:json)?\s*(.*?)\s*```$", text, re.DOTALL | re.IGNORECASE)
    if fenced:
        text = fenced.group(1)
    dec = json.JSONDecoder()
    starts = [m.start() for m in re.finditer(r"\{", text)][:MAX_JSON_START_TRIES]
    for pos in starts:
        try:
            obj, _ = dec.raw_decode(text[pos:])
        except ValueError:
            continue
        if isinstance(obj, dict):
            return obj
    raise ValidationFailure("reply is not a JSON object")


def _normalise_enums(d: dict) -> None:
    if isinstance(d.get("severity"), str):
        d["severity"] = d["severity"].strip().upper()
    if isinstance(d.get("confidence"), str):
        d["confidence"] = d["confidence"].strip().lower()
    if isinstance(d.get("incident_type"), str):
        d["incident_type"] = re.sub(r"[\s-]+", "_", d["incident_type"].strip().lower())


def _reason(e: ValidationError) -> str:
    parts = [f"{'.'.join(str(p) for p in err['loc']) or 'reply'}: {err['msg']}" for err in e.errors()[:5]]
    return "; ".join(parts)[:400]


def parse_llm_output(raw: Any) -> tuple[LLMTriage, list[Issue]]:
    """Raw model reply (str or dict) -> validated LLMTriage plus notes about anything odd."""
    if isinstance(raw, dict):
        data = dict(raw)
    elif isinstance(raw, str):
        if not raw.strip():
            raise ValidationFailure("reply is empty")
        if len(raw) > MAX_RAW_CHARS:
            raise ValidationFailure("reply is too large")
        data = _extract_json_object(raw)
    else:
        raise ValidationFailure("reply is empty or not text")

    issues: list[Issue] = []
    for key in sorted(set(data) - set(LLMTriage.model_fields)):
        issues.append(_issue("llm_set_safety_field" if key in SAFETY_FIELDS else "ignored_field", key))
    if isinstance(data.get("plan"), list):
        for step in data["plan"]:
            if isinstance(step, dict):
                for key in sorted(set(step) - set(LLMStep.model_fields)):
                    issues.append(_issue("llm_set_safety_field" if key in SAFETY_FIELDS else "ignored_field",
                                         f"plan.{key}"))
    _normalise_enums(data)
    try:
        llm = LLMTriage.model_validate(data)
    except ValidationError as e:
        raise ValidationFailure(_reason(e)) from None

    if not llm.summary.strip():
        raise ValidationFailure("summary: must not be empty")
    if not llm.uncertainty.strip():
        raise ValidationFailure("uncertainty: must not be empty")
    steps = [s for s in llm.plan if s.step.strip()]
    if not steps:
        raise ValidationFailure("plan: must contain at least one non-empty step")
    return llm.model_copy(update={"plan": steps}), issues


# ================================================================= sanitising
def _clip(text: str, limit: int, field_name: str, issues: list[Issue]) -> str:
    text = re.sub(r"\s+", " ", text).strip()
    if len(text) > limit:
        issues.append(_issue("truncated", field_name))
        return text[: limit - 1].rstrip() + "…"
    return text


def _dedupe(seq: Iterable[str]) -> list[str]:
    seen, out = set(), []
    for x in seq:
        if x not in seen:
            seen.add(x)
            out.append(x)
    return out


def sanitize(llm: LLMTriage, valid_ids: Iterable[str], source: str = "llm") -> tuple[TriageResult, list[Issue]]:
    """Make a well-formed answer safe to use: real citations, real tools, registry-owned impact."""
    valid = set(valid_ids)
    issues: list[Issue] = []
    fake: list[str] = []

    def keep_real(ids: list[str]) -> list[str]:
        out = []
        for i in _dedupe(ids):
            if i in valid:
                out.append(i)
            elif i not in fake:
                fake.append(i)
        return out

    evidence_ids = keep_real(llm.evidence_ids)
    steps: list[ActionStep] = []
    for n, s in enumerate(llm.plan[:PLAN_MAX], start=1):
        tool = s.tool.strip() if s.tool else None
        if tool and tool not in TOOL_IMPACT:
            issues.append(_issue("unknown_tool", f"{tool} (step {n})"))
            tool = None                      # keep the advice, drop anything executable
        steps.append(ActionStep(
            step=_clip(s.step, STEP_MAX, f"plan[{n}].step", issues),
            tool=tool, impact=impact_of(tool),
            rationale=_clip(s.rationale, RATIONALE_MAX, f"plan[{n}].rationale", issues),
            evidence_ids=keep_real(s.evidence_ids)))
    if len(llm.plan) > PLAN_MAX:
        issues.append(_issue("truncated", "plan"))

    missing = [m for m in (re.sub(r"\s+", " ", q).strip() for q in llm.missing_info) if m]
    if len(missing) > MISSING_MAX:
        issues.append(_issue("truncated", "missing_info"))
    missing = [_clip(m, MISSING_ITEM_MAX, "missing_info[]", issues) for m in missing[:MISSING_MAX]]

    confidence = llm.confidence
    for f in fake:
        issues.append(_issue("hallucinated_citation", f))
    if fake and confidence == "high":
        confidence = "medium"                # a model that invents sources has not earned "high"
        issues.append(_issue("confidence_capped", "high -> medium: hallucinated citation"))

    result = TriageResult(
        incident_type=llm.incident_type, severity=llm.severity, confidence=confidence,
        summary=_clip(llm.summary, SUMMARY_MAX, "summary", issues),
        evidence_ids=evidence_ids,
        uncertainty=_clip(llm.uncertainty, UNCERTAINTY_MAX, "uncertainty", issues),
        missing_info=missing, plan=steps, source=source)  # requires_human / overrides: M7's job
    return result, issues


def validate(raw: Any, evidence: Iterable[Evidence], source: str = "llm") -> tuple[TriageResult, list[Issue]]:
    llm, parse_issues = parse_llm_output(raw)
    result, san_issues = sanitize(llm, {e.id for e in evidence}, source=source)
    return result, parse_issues + san_issues


# ================================================================= retry + fallback
@dataclass
class TriageRun:
    result: TriageResult
    issues: list[Issue] = field(default_factory=list)
    attempts: list[dict] = field(default_factory=list)   # what happened on each call (for the trace)
    used_fallback: bool = False


def _raw_text(raw: Any) -> str:
    if raw is None:
        return ""
    return (raw if isinstance(raw, str) else json.dumps(raw, default=str))[:LOG_RAW_CHARS]


def _last_resort() -> TriageResult:
    """Used only if even the rules triager fails. Errs toward attention: unknown + broken = SEV2."""
    return TriageResult(
        incident_type="unknown", severity="SEV2", confidence="low",
        summary="Automated triage could not classify this report.",
        uncertainty="Both the language model and the rules triager failed, so nothing is known beyond the report.",
        missing_info=["Everything: a human must read the original report."],
        plan=[ActionStep(step="Read the original report and classify it manually", tool=None,
                         rationale="automated triage failed"),
              ActionStep(step="Create a ticket so the report is not lost", tool="create_ticket",
                         impact="safe", rationale="safe and reversible")],
        source="fallback")


def run_triager(primary: Triager, incident: Incident, signals: Signals, evidence: list[Evidence],
                fallback: Any = _DEFAULT) -> TriageRun:
    """Call the triager (at most twice), validate, and fall back to the rules triager on failure."""
    valid_ids = {e.id for e in evidence}
    attempts: list[dict] = []
    feedback: Optional[str] = None
    reason = ""

    for n in (1, 2):
        raw: Any = None
        try:
            raw = primary.triage(incident, signals, evidence, feedback=feedback)
            llm, parse_issues = parse_llm_output(raw)
            result, san_issues = sanitize(llm, valid_ids, source=primary.source)
            attempts.append({"attempt": n, "ok": True, "error": None, "raw": _raw_text(raw)})
            return TriageRun(result, parse_issues + san_issues, attempts, used_fallback=False)
        except ValidationFailure as e:
            reason, feedback = e.reason, f"Reason: {e.reason}."
        except Exception as e:                                    # timeouts, API errors, anything
            reason, feedback = f"{type(e).__name__}: {e}", None
        attempts.append({"attempt": n, "ok": False, "error": reason[:500], "raw": _raw_text(raw)})

    issues = [_issue("llm_failed", reason[:300])]
    if fallback is _DEFAULT:
        fallback = None if primary.source == "rules" else RulesTriager()

    result: Optional[TriageResult] = None
    how = "last_resort"
    if fallback is not None:
        try:
            raw = fallback.triage(incident, signals, evidence)
            llm, parse_issues = parse_llm_output(raw)
            result, san_issues = sanitize(llm, valid_ids, source="fallback")
            issues += parse_issues + san_issues
            how = "rules"
        except Exception as e:
            issues.append(_issue("fallback_failed", f"{type(e).__name__}: {e}"[:300]))
    if result is None:
        result = _last_resort()

    sub: list[Issue] = []
    result = result.model_copy(update={
        "source": "fallback", "confidence": "low", "requires_human": True,
        "summary": _clip(f"{FALLBACK_PREFIX} {result.summary}", SUMMARY_MAX, "summary", sub),
        "uncertainty": _clip(f"LLM triage failed ({reason[:150]}). {result.uncertainty}", UNCERTAINTY_MAX,
                             "uncertainty", sub),
    })
    issues.append(_issue("fallback_used", how))
    return TriageRun(result, issues + sub, attempts, used_fallback=True)


# ================================================================= manual testing CLI
def main(argv: list[str]) -> int:
    """python -m triage.validate <case.json> [--mode auto|offline|live]
                                 [--fault invalid_json|timeout|hallucinate|downplay]"""
    import argparse
    import sys
    from pathlib import Path
    from .context import load_case, load_context
    from .llm import make_triager
    from .retrieval import retrieve
    from .signals import compute_signals
    from .stubs import StubTriager, downplay, hallucinate_citation

    ap = argparse.ArgumentParser(prog="python -m triage.validate")
    ap.add_argument("case")
    ap.add_argument("--mode", default="offline", choices=["auto", "offline", "live"])
    ap.add_argument("--fault", choices=["invalid_json", "timeout", "hallucinate", "downplay"],
                    help="replace the model with a stub that misbehaves in one specific way")
    a = ap.parse_args(argv)

    case = load_case(Path(a.case))
    ctx = load_context(overrides=case.get("context_overrides"))
    inc = Incident.model_validate(case["incident"])
    sig = compute_signals(inc, ctx)
    ev = retrieve(inc, sig, ctx)

    if a.fault == "invalid_json":
        triager = StubTriager(["this is not json", "{still: not json"], name="stub:invalid-json")
    elif a.fault == "timeout":
        triager = StubTriager([TimeoutError("simulated timeout")] * 2, name="stub:timeout")
    elif a.fault == "hallucinate":
        triager = hallucinate_citation()
    elif a.fault == "downplay":
        triager = downplay("SEV4", "bug")
    else:
        triager = make_triager(a.mode)

    run = run_triager(triager, inc, sig, ev)
    r = run.result
    print(f"triager      : {triager.name}   (signals flags: {sig.high_risk_flags or 'none'})")
    for at in run.attempts:
        print(f"attempt {at['attempt']}    : {'OK' if at['ok'] else 'FAILED - ' + str(at['error'])}")
    print(f"used fallback: {run.used_fallback}")
    print(f"M6 issues    : {run.issues or 'none'}")
    print(f"\n[{r.severity}] {r.incident_type}  confidence={r.confidence}  source={r.source}")
    print(f"summary      : {r.summary}")
    print(f"cited        : {r.evidence_ids}")
    print(f"uncertainty  : {r.uncertainty}")
    print(f"missing info : {r.missing_info}")
    print("plan         :")
    for n, s in enumerate(r.plan, 1):
        tool = f"{s.tool} [{s.impact}]" if s.tool else "manual"
        print(f"  {n}. ({tool}) {s.step}")
    print("\nNOTE: requires_human/policy overrides are set by M7, not here.")
    return 0


if __name__ == "__main__":
    import sys
    sys.exit(main(sys.argv[1:]))
