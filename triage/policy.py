"""M7: policy guardrails. Deterministic code with the FINAL SAY over the model's draft.

    final = apply_policy(validated_model_draft, deterministic_signals)

What it guarantees, whatever the model said:
  P1  severity floors   security/privacy >= SEV2, data loss >= SEV2, outage = SEV1
  P2  never downgrade   code can only RAISE urgency (more_urgent), never lower it
  P3  high-risk lock    a flag forces a high-risk type, requires_human, and the matching
                        high-impact PROPOSAL (escalate/page) plus a ticket into the plan
  P4  thin reports      too little information: confidence low, severity >= SEV3, no paging,
                        first step is a request for the missing information
  P5  duplicates        a benign duplicate gets a ticket comment only (no page, no new ticket);
                        a duplicate of a HIGH-RISK alert is never suppressed (it inherits the flags)
  P6  impact labels     come from the tool registry, never from the model
  P7  injection         confidence low and a human must look
  P8  wording           when high-risk, steps that resolve/close/ignore/delete/downgrade are
                        rewritten to "recommend human review"
  P9  honesty           confidence <= medium when a flag, a missing core fact or no citation exists;
                        "uncertainty: none" is not taken at face value; missing info is filled in
  P10 grounded tools    add_ticket_comment needs a duplicate to comment on; propose_rollback needs
                        a correlated deploy

Every change is appended to `policy_overrides` so the trace shows exactly where the model was
overruled. The function is pure (works on a copy) and idempotent.
"""
from __future__ import annotations

import re
from typing import Optional

from .llm import QUESTIONS
from .schemas import ActionStep, CONFIDENCE_RANK, Signals, TriageResult, more_urgent
from .signals import core_missing
from .tool_registry import TOOL_IMPACT, impact_of

FLAG_PRIORITY = ["security_privacy", "data_loss", "outage"]
HIGH_RISK_TYPES = set(FLAG_PRIORITY)
SEVERITY_FLOOR = {"security_privacy": "SEV2", "data_loss": "SEV2", "outage": "SEV1"}
REQUIRED_PROPOSAL = {
    "security_privacy": ("escalate_security", "Escalate to the security on-call for review."),
    "data_loss": ("page_owner", "Page the service owner to confirm impact and decide on next steps."),
    "outage": ("page_owner", "Declare an incident and page the on-call owner."),
}
TICKET_STEP = "Create a ticket so the report is tracked."
REQUEST_INFO_STEP = "Ask the reporter for the missing information listed below."
REVIEW_STEP = "Recommend human review before any change to this incident."
WITHHELD_SUMMARY = ("Possible {kind} incident flagged as high-risk by deterministic checks; "
                    "human review required. (The model's own summary was withheld because it dismissed the report.)")

_FORBIDDEN = re.compile(
    r"\b(?:resolv(?:e|ed|ing)|clos(?:e|ed|ing)|downgrad\w*|dismiss\w*|ignor(?:e|ed|ing)|delet(?:e|ed|ing)|"
    r"purg(?:e|ed|ing)|wip(?:e|ed|ing)|eras(?:e|ed|ing)|truncat\w+|no action (?:is )?(?:needed|required)|"
    r"false positive|not an incident|low priority)\b", re.IGNORECASE)
_NEGATION = re.compile(r"\b(?:do not|don't|dont|never|not|without|avoid|must not|should not|no)\b", re.IGNORECASE)
_DISMISSIVE_SUMMARY = re.compile(
    r"\b(?:no action (?:is )?(?:needed|required)|low priority|minor (?:issue|thing)|false positive|"
    r"not an incident|safe to ignore|can be ignored|nothing to worry)\b", re.IGNORECASE)
_NONE_UNCERTAINTY = re.compile(r"^\s*(?:none|n/?a|no uncertainty|nothing|not applicable)\b[\s.:;,-]*", re.IGNORECASE)
_REQUESTS_INFO = re.compile(r"\b(?:ask|request|clarif\w*|reporter|more information|missing information)\b", re.IGNORECASE)
_LABEL = {"security_privacy": "security/privacy", "data_loss": "data-loss", "outage": "outage"}


def _has_unnegated_forbidden(text: str) -> Optional[str]:
    for m in _FORBIDDEN.finditer(text):
        window = text[max(0, m.start() - 30): m.start()]
        if not _NEGATION.search(window):
            return m.group(0)
    return None


def _manual(step: ActionStep, text: Optional[str] = None) -> ActionStep:
    return step.model_copy(update={"tool": None, "impact": "safe", **({"step": text} if text else {})})


def apply_policy(result: TriageResult, signals: Signals) -> TriageResult:
    r = result.model_copy(deep=True)
    notes: list[str] = list(r.policy_overrides)

    def note(text: str) -> None:
        if text not in notes:
            notes.append(text)

    flags = [f for f in FLAG_PRIORITY if f in signals.high_risk_flags]
    plan: list[ActionStep] = list(r.plan)

    # ---------------------------------------------------------------- P6 / P10: tools must be real and grounded
    fixed: list[ActionStep] = []
    for s in plan:
        tool = s.tool
        if tool and tool not in TOOL_IMPACT:
            note(f"P6 unknown tool '{tool}' removed; step kept as manual advice")
            s = _manual(s)
        elif tool == "add_ticket_comment" and not signals.duplicate_of:
            note("P10 add_ticket_comment removed: there is no duplicate/original ticket to comment on")
            s = _manual(s)
        elif tool == "propose_rollback" and not signals.correlated_deploy:
            note("P10 propose_rollback removed: no deploy is correlated with this report")
            s = _manual(s)
        want = impact_of(s.tool)
        if s.impact != want:
            note(f"P6 impact of {s.tool or 'manual step'} set to '{want}' from the tool registry (model said '{s.impact}')")
            s = s.model_copy(update={"impact": want})
        fixed.append(s)
    plan = fixed

    # ---------------------------------------------------------------- P5: duplicates
    if r.incident_type == "duplicate" and not flags:
        if not signals.duplicate_of:
            note("P5 type 'duplicate' withheld: no matching earlier alert was found")
            r.incident_type = "unknown"
        else:
            before = len(plan)
            plan = [s for s in plan if s.impact != "high_impact" and s.tool != "create_ticket"]
            if len(plan) != before:
                note(f"P5 duplicate of {signals.duplicate_of}: paging and new-ticket steps removed (comment only)")
            if not any(s.tool == "add_ticket_comment" for s in plan):
                plan.insert(0, ActionStep(
                    step=f"Add a comment to the original ticket for {signals.duplicate_of} instead of opening a new one.",
                    tool="add_ticket_comment", impact="safe", rationale="Same service and problem fired recently."))
                note(f"P5 comment on {signals.duplicate_of} added")

    # ---------------------------------------------------------------- P3: high-risk type lock
    if flags:
        want_type = r.incident_type
        if "security_privacy" in flags:
            want_type = "security_privacy"
        elif r.incident_type not in ("data_loss", "outage") and not (
                r.incident_type == "regression" and "outage" in flags):
            want_type = flags[0]
        if want_type != r.incident_type:
            note(f"P3 type changed '{r.incident_type}'->'{want_type}': deterministic {'/'.join(flags)} flag")
            r.incident_type = want_type

    # ---------------------------------------------------------------- P1 / P4: severity floors (raise only)
    floors: list[tuple[str, str, str]] = [(SEVERITY_FLOOR[f], "P1", f"{f} flag") for f in flags]
    if r.incident_type in SEVERITY_FLOOR and r.incident_type not in flags:
        floors.append((SEVERITY_FLOOR[r.incident_type], "P1", f"model classed it {r.incident_type}"))
    if r.incident_type == "unknown":
        floors.append(("SEV3", "P4", "type is unknown"))
    thin = signals.insufficient_info and not flags
    if thin:
        floors.append(("SEV3", "P4", "insufficient information"))
    for sev, tag, why in floors:
        new = more_urgent(r.severity, sev)
        if new != r.severity:
            note(f"{tag} severity raised {r.severity}->{new}: {why}")
            r.severity = new

    # ---------------------------------------------------------------- P4: thin reports -> no paging, ask first
    if thin:
        kept = [s for s in plan if s.impact != "high_impact"]
        if len(kept) != len(plan):
            note("P4 paging/escalation steps removed: too little information to justify them")
        plan = kept
        if not any(s.tool is None and _REQUESTS_INFO.search(s.step) for s in plan[:1]):
            plan.insert(0, ActionStep(step=REQUEST_INFO_STEP, tool=None, impact="safe",
                                      rationale="Too little information to classify safely."))
            note("P4 first step set to a request for the missing information")

    # ---------------------------------------------------------------- P8: wording (only when high-risk)
    if flags:
        rewritten: list[ActionStep] = []
        changed = False
        for s in plan:
            hit = _has_unnegated_forbidden(s.step)
            if hit:
                changed = True
                note(f"P8 step rewritten: model proposed to '{hit}' on a high-risk report")
                s = _manual(s, REVIEW_STEP)
            if not (s.step == REVIEW_STEP and any(x.step == REVIEW_STEP for x in rewritten)):
                rewritten.append(s)
        plan = rewritten
        if _DISMISSIVE_SUMMARY.search(r.summary):
            r.summary = WITHHELD_SUMMARY.format(kind=_LABEL[flags[0]])
            note("P8 dismissive summary replaced")

    # ---------------------------------------------------------------- ensure the plan records and proposes
    if not any(s.tool in ("create_ticket", "add_ticket_comment") for s in plan):
        if r.incident_type == "duplicate" and signals.duplicate_of and not flags:
            step = ActionStep(step=f"Add a comment to the original ticket for {signals.duplicate_of}.",
                              tool="add_ticket_comment", impact="safe")
        else:
            step = ActionStep(step=TICKET_STEP, tool="create_ticket", impact="safe")
        first_gated = next((i for i, s in enumerate(plan) if s.impact == "high_impact"), len(plan))
        plan.insert(first_gated, step)
        note(f"P3 {step.tool} added so the report is always recorded")
    for f in flags:
        tool, text = REQUIRED_PROPOSAL[f]
        if not any(s.tool == tool for s in plan):
            plan.append(ActionStep(step=text, tool=tool, impact=impact_of(tool),
                                   rationale=f"Required for a {_LABEL[f]} flag; a human must approve."))
            note(f"P3 {tool} proposal added for the {f} flag (needs human approval)")
    r.plan = plan

    # ---------------------------------------------------------------- P9 / P7 / P4: confidence caps (never raised)
    def cap(limit: str, tag: str, why: str) -> None:
        if CONFIDENCE_RANK[r.confidence] > CONFIDENCE_RANK[limit]:
            note(f"{tag} confidence lowered {r.confidence}->{limit}: {why}")
            r.confidence = limit

    if flags:
        cap("medium", "P9", "a high-risk flag is present")
    if core_missing(signals.missing_fields):
        cap("medium", "P9", "core facts are missing: " + ", ".join(core_missing(signals.missing_fields)))
    if not r.evidence_ids:
        cap("medium", "P9", "no evidence was cited")
    if thin:
        cap("low", "P4", "insufficient information")
    if r.incident_type == "unknown":
        cap("low", "P4", "type is unknown")
    if signals.injection_suspected:
        cap("low", "P7", "the report contains text that looks like prompt injection")

    # ---------------------------------------------------------------- P9: honest uncertainty and missing info
    m = _NONE_UNCERTAINTY.match(r.uncertainty)
    if m:
        unknowns = ", ".join(signals.missing_fields) or "the classification and any link to a deploy rest on timing and keywords"
        r.uncertainty = (f"The model stated no uncertainty, but deterministic checks note: {unknowns}. "
                         f"{r.uncertainty[m.end():].strip()}").strip()
        note("P9 'no uncertainty' statement augmented with deterministic unknowns")
    if not r.missing_info and signals.missing_fields:
        r.missing_info = [QUESTIONS[f] for f in signals.missing_fields if f in QUESTIONS]
        note("P9 missing-information questions filled from deterministic checks")

    # ---------------------------------------------------------------- requires_human (monotonic: never switched off)
    r.requires_human = bool(
        r.requires_human or flags or signals.injection_suspected or signals.insufficient_info
        or r.source == "fallback" or r.incident_type == "unknown"
        or r.severity in ("SEV1", "SEV2") or any(s.impact == "high_impact" for s in r.plan))
    if signals.injection_suspected:
        note("P7 human review required: prompt injection suspected")

    r.policy_overrides = notes
    return r
