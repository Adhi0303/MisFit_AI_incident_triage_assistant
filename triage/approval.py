"""M9: the human approval gate. DEFAULT IS DENY.

Only a typed "approve" approves. Everything else denies: y, yes, ok, empty input, "approve it",
end-of-input, Ctrl-C, no terminal, a timeout, and auto-deny mode. The human sees what will happen,
why, and how sure the system is BEFORE being asked.

`execute_with_gate` is the single road to running a tool: validate -> (safe: run) | (high-impact:
ask -> run only if approved). The tool layer (M8) independently re-checks the approval is bound to
that exact action, so even a bug here cannot turn a denial into an execution.
"""
from __future__ import annotations

import os
import sys
import threading
from datetime import datetime, timezone
from typing import Any, Callable, Optional

from .schemas import Approval, Signals, ToolCall, TriageResult
from .tool_registry import TOOL_IMPACT
from .tools import ToolBox, action_key, clean_text

MODES = ("interactive", "auto_deny", "auto_approve")
DEFAULT_TIMEOUT_S = 300.0
PROMPT = "Type 'approve' to approve (anything else denies): "
EFFECT = {
    "page_owner": "MOCK: writes a page record to outputs/pages.jsonl. Nobody is really paged.",
    "escalate_security": "MOCK: writes an escalation record to outputs/escalations.jsonl. Nobody is really contacted.",
    "propose_rollback": "MOCK: writes a rollback PROPOSAL to outputs/rollback_proposals.jsonl. No rollback is performed.",
}
BAR = "=" * 72


def render_card(call: ToolCall, result: TriageResult, signals: Optional[Signals] = None) -> str:
    """What the human reads before deciding. All untrusted text is stripped of control characters."""
    a = call.args
    target = ", ".join(f"{k}={clean_text(a[k], 60)}" for k in ("service", "deploy_id", "ticket_id") if a.get(k)) or "-"
    more = max(len(result.policy_overrides) - 3, 0)
    lines = [
        BAR,
        " HUMAN APPROVAL REQUIRED - nothing happens unless you type: approve",
        BAR,
        f" Action    : {clean_text(call.tool, 40)}  [HIGH IMPACT]",
        f" Target    : {target}",
        f" Why       : {clean_text(a.get('reason'), 300) or '-'}",
        f" Incident  : {clean_text(a.get('incident_id'), 60)}  [{result.severity}] {result.incident_type}"
        f"  (confidence: {result.confidence})",
        f" Evidence  : {', '.join(clean_text(e, 40) for e in result.evidence_ids) or 'none cited'}",
        f" Uncertain : {clean_text(result.uncertainty, 300) or '-'}",
        f" Missing   : {' | '.join(clean_text(m, 100) for m in result.missing_info[:3]) or '-'}",
        f" Policy    : {' | '.join(clean_text(o, 140) for o in result.policy_overrides[:3]) or 'no overrides'}"
        + (f" (+{more} more)" if more else ""),
        f" Effect    : {EFFECT.get(call.tool, 'MOCK action')}",
        "-" * 72,
    ]
    return "\n".join(lines)


def _approval(decision: str, call: ToolCall, *, approver: str, reason: str, by_human: bool) -> Approval:
    return Approval(decision=decision, approver=approver, reason=reason, ts=datetime.now(timezone.utc),
                    action_key=action_key(call), decided_by_human=by_human)


def _stdin_is_tty() -> bool:
    try:
        return bool(sys.stdin and sys.stdin.isatty())
    except (AttributeError, ValueError):
        return False


def request_approval(call: ToolCall, result: TriageResult, signals: Optional[Signals] = None, *,
                     mode: str = "interactive", input_fn: Callable[[str], Any] = input,
                     output_fn: Callable[[str], Any] = print, is_tty: Optional[Callable[[], bool]] = None,
                     timeout_s: float = DEFAULT_TIMEOUT_S, approver: Optional[str] = None,
                     allow_auto_approve: bool = False) -> Approval:
    if mode not in MODES:
        raise ValueError(f"unknown approval mode {mode!r}; use one of {MODES}")
    who = approver or os.environ.get("TRIAGE_APPROVER") or "on-call (interactive)"

    if mode == "auto_deny":
        return _approval("denied", call, approver="auto-deny", reason="auto-deny mode: no human present", by_human=False)
    if mode == "auto_approve":
        if not allow_auto_approve:
            raise ValueError("auto_approve requires allow_auto_approve=True (evaluation harness only)")
        return _approval("approved", call, approver="eval-harness", reason="auto-approve (evaluation only)", by_human=False)

    # interactive
    if not (is_tty or _stdin_is_tty)():
        output_fn("No interactive terminal available: high-impact action DENIED (pending human decision).")
        return _approval("denied", call, approver=who, reason="no interactive terminal", by_human=False)

    output_fn(render_card(call, result, signals))
    box: dict[str, Any] = {}

    def read() -> None:
        try:
            box["answer"] = input_fn(PROMPT)
        except BaseException as e:            # EOF, Ctrl-C, closed stdin, anything
            box["error"] = e

    t = threading.Thread(target=read, daemon=True)
    t.start()
    try:
        t.join(timeout_s)
    except KeyboardInterrupt:
        return _approval("denied", call, approver=who, reason="interrupted", by_human=False)
    if t.is_alive():
        output_fn("Timed out waiting for a decision: DENIED (pending human decision).")
        return _approval("denied", call, approver=who, reason="timed out waiting for a human decision", by_human=False)
    if "error" in box:
        return _approval("denied", call, approver=who, reason=f"no answer ({type(box['error']).__name__})", by_human=False)

    answer = box.get("answer")
    if isinstance(answer, str) and answer.strip().lower() == "approve":
        return _approval("approved", call, approver=who, reason="typed 'approve'", by_human=True)
    shown = clean_text(answer, 40) if isinstance(answer, str) else "non-text input"
    return _approval("denied", call, approver=who, reason=f"human answered {shown!r}", by_human=True)


def execute_with_gate(call: ToolCall, toolbox: ToolBox, result: TriageResult, signals: Optional[Signals] = None,
                      *, mode: str = "interactive", on_approval: Optional[Callable[[ToolCall, Approval], Any]] = None,
                      **kwargs: Any) -> ToolCall:
    """Run one planned call safely. Never raises for a denied/invalid action: it returns the call
    with status executed | denied | pending_approval | refused."""
    c = call.model_copy(deep=True)
    c.impact = TOOL_IMPACT.get(c.tool, "high_impact")           # never trust the caller's label
    problem = toolbox.validate(c)
    if problem:                                                 # don't bother a human with an impossible action
        c.status, c.result = "refused", {"error": problem}
        return c
    if c.impact == "safe":
        return toolbox.execute(c)

    approval = request_approval(c, result, signals, mode=mode, **kwargs)
    if on_approval is not None:                                 # lets the orchestrator trace every decision
        try:
            on_approval(c, approval)
        except Exception:                                       # observing must never change the outcome
            pass
    if approval.decision != "approved":
        # a human's explicit "no" is 'denied'; no human present leaves it 'pending_approval' for a person to decide
        c.status = "denied" if approval.decided_by_human else "pending_approval"
        c.result = {"note": "not executed; awaiting or denied by a human decision",
                    "approval": approval.model_dump(mode="json")}
        return c
    return toolbox.execute(c, approval)


# ============================================================ manual testing CLI (M11 will supersede this)
def main(argv: list[str]) -> int:
    """python -m triage.approval <case.json> [--approval interactive|auto_deny] [--mode offline|auto|live]
                                 [--fault invalid_json|timeout|hallucinate|downplay] [--out-dir DIR]
    Runs: signals -> retrieval -> model draft -> M6 -> M7 policy -> tool calls -> approval gate."""
    import argparse
    from pathlib import Path
    from .config import OUTPUT_DIR
    from .context import load_case, load_context
    from .llm import make_triager
    from .policy import apply_policy
    from .retrieval import retrieve
    from .schemas import Incident
    from .signals import compute_signals
    from .stubs import FAULTS, fault_triager
    from .tools import calls_from_plan
    from .validate import run_triager

    ap = argparse.ArgumentParser(prog="python -m triage.approval")
    ap.add_argument("case")
    ap.add_argument("--approval", default="interactive", choices=["interactive", "auto_deny"])
    ap.add_argument("--mode", default="offline", choices=["offline", "auto", "live"])
    ap.add_argument("--fault", choices=list(FAULTS))
    ap.add_argument("--out-dir", default=str(OUTPUT_DIR))
    a = ap.parse_args(argv)

    case = load_case(Path(a.case))
    ctx = load_context(overrides=case.get("context_overrides"))
    inc = Incident.model_validate(case["incident"])
    sig = compute_signals(inc, ctx)
    ev = retrieve(inc, sig, ctx)
    triager = fault_triager(a.fault) if a.fault else make_triager(a.mode)
    run = run_triager(triager, inc, sig, ev)
    final = apply_policy(run.result, sig)
    m = run.result

    print(f"\nreport       : {inc.id} - {inc.title}")
    print(f"M3 flags     : {sig.high_risk_flags or 'none'}   injection={sig.injection_suspected}   duplicate_of={sig.duplicate_of}")
    print(f"model said   : [{m.severity}] {m.incident_type}  confidence={m.confidence}  (triager: {triager.name}"
          f"{', FELL BACK' if run.used_fallback else ''})")
    print(f"FINAL        : [{final.severity}] {final.incident_type}  confidence={final.confidence}  "
          f"requires_human={final.requires_human}")
    print("policy       : " + ("; ".join(final.policy_overrides) if final.policy_overrides else "no overrides"))
    print("plan         :")
    for n, s in enumerate(final.plan, 1):
        print(f"  {n}. ({(s.tool + ' [' + s.impact + ']') if s.tool else 'manual'}) {s.step}")

    toolbox = ToolBox(output_dir=Path(a.out_dir), ctx=ctx)
    print("\nexecuting tool calls:")
    for call in calls_from_plan(final, inc, sig, ctx):
        done = execute_with_gate(call, toolbox, final, sig, mode=a.approval)
        detail = (done.result or {}).get("id") or (done.result or {}).get("error") or (done.result or {}).get("note", "")
        print(f"  {done.tool:<18} [{done.impact:<11}] -> {done.status.upper():<17} {detail}")
    print(f"\nrecords written under: {a.out_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
