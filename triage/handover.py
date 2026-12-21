"""Handover note: a short, paste-ready summary of a triage for Slack or a ticket.

The report text is untrusted and the note is meant to be pasted into systems that act on markup, so
every piece of report text is defanged first: no @mentions (a pasted "@channel" would page a whole
workspace), no links, no HTML or markup characters. Plain ASCII, short enough to read in a thread.
"""
from __future__ import annotations

import re
from typing import Optional

from .pipeline import RunOutput
from .tools import clean_text

FORMATS = ("slack", "markdown")
TYPE_WORDS = {
    "security_privacy": "Security or privacy incident", "data_loss": "Possible data loss", "outage": "Outage",
    "regression": "Likely regression after a deploy", "performance": "Performance problem", "bug": "Bug",
    "duplicate": "Duplicate of an earlier report", "unknown": "Not enough information to classify",
}
TOOL_WORDS = {
    "create_ticket": "Create a ticket", "add_ticket_comment": "Comment on the original ticket",
    "page_owner": "Page the service owner", "escalate_security": "Escalate to security on-call",
    "propose_rollback": "Propose a rollback",
}
DONE_WORDS = {"create_ticket": "Created ticket", "add_ticket_comment": "Added comment"}
MAX_EVIDENCE, MAX_STEPS = 4, 5


def safe(value, limit: int = 300) -> str:
    """Untrusted text -> one plain ASCII line that cannot mention anyone, link anywhere or format anything."""
    s = clean_text(value, limit * 2).encode("ascii", "replace").decode("ascii")
    s = re.sub(r"(?i)\bhttps?://", "url:", s)
    s = re.sub(r"(?i)\bwww\.", "www ", s)
    s = re.sub(r"\s*[-=]+>\s*", " to ", s)           # keep "SEV4->SEV2" readable once < and > are removed
    s = s.replace("@", "(at)")                       # @channel, @here, @user, <@U123>
    s = re.sub(r"#(?=\d)", "No.", s)                 # #123 would auto-link to an issue
    s = re.sub(r"[<>\[\]`*_~|\\{}]", " ", s)         # markup, HTML, tables, escapes
    s = re.sub(r"\s{2,}", " ", s).strip()
    return s if len(s) <= limit else s[: limit - 3].rstrip() + "..."


def _cite(e) -> str:
    """A short label for one piece of evidence: documents by title, records by their one-line fact."""
    if e.kind == "runbook":
        what = e.snippet.split(":")[0]
    elif e.kind == "past_incident":
        what = e.snippet.split(" (")[0]
    else:
        what = e.snippet
    return f"{safe(e.id, 40)} ({safe(what, 100)})"


def render_handover(out: RunOutput, fmt: str = "slack") -> str:
    if fmt not in FORMATS:
        raise ValueError(f"unknown format {fmt!r}; use one of {FORMATS}")
    bold = (lambda x: f"*{x}*") if fmt == "slack" else (lambda x: f"**{x}**")
    r, inc, sig = out.result, out.incident, out.signals
    waiting = [c for c in out.calls if c.status == "pending_approval"]

    head = f"[{r.severity}] {TYPE_WORDS.get(r.incident_type, safe(r.incident_type, 30))} (confidence: {r.confidence})"
    if waiting:
        head += ", human decision needed"
    elif r.requires_human:
        head += ", human review needed"
    lines = [bold(head)]
    svc = safe(sig.resolved_service or inc.service or "service not stated", 40)
    lines.append(f"Report {safe(inc.id, 40)}: {safe(inc.title, 140) or '(no title)'} "
                 f"({svc}, {inc.source.replace('_', ' ')}, reported {inc.reported_at.strftime('%d %b %H:%M')} UTC)")
    if out.error:
        lines += ["", bold("Automated triage hit an internal error. Read the original report.")]
    elif r.source == "fallback":
        lines += ["", bold("Automated triage failed; this is a cautious fallback. Read the original report.")]
    if sig.injection_suspected:
        lines += ["", "The report contained text that looked like instructions to the AI; it was ignored."]

    lines += ["", bold("What we know"), f"- {safe(r.summary, 400)}"]
    by_id = {e.id: e for e in out.evidence}
    cited = [by_id[i] for i in r.evidence_ids if i in by_id][:MAX_EVIDENCE]
    if cited:
        lines.append("- Evidence: " + "; ".join(_cite(e) for e in cited))
    else:
        lines.append("- Evidence: none cited")
    lines += ["", bold("Not sure about"), f"- {safe(r.uncertainty, 300)}"]
    if r.missing_info:
        lines.append("- Still needed: " + "; ".join(safe(m, 120) for m in r.missing_info[:4]))

    if r.policy_overrides:
        m = out.model_result
        lines += ["", bold("Safety rules changed this"),
                  f"- The model proposed [{m.severity}] {safe(m.incident_type, 30)}; the final result is [{r.severity}] "
                  f"{safe(r.incident_type, 30)}."]
        lines += [f"- {safe(o, 160)}" for o in r.policy_overrides[:4]]

    done = [c for c in out.calls if c.impact == "safe" and c.status == "executed"]
    if done:
        lines += ["", bold("Done so far")]
        for c in done:
            rec = safe((c.result or {}).get("id"), 30)
            extra = f" on {safe(c.args.get('ticket_id'), 30)}" if c.tool == "add_ticket_comment" and c.args.get("ticket_id") else ""
            lines.append(f"- {DONE_WORDS.get(c.tool, safe(c.tool, 40))} {rec}{extra}".rstrip())

    risky = [c for c in out.calls if c.impact == "high_impact"]
    if risky:
        lines += ["", bold("High-impact actions")]
        for c in risky:
            target = safe(c.args.get("service") or c.args.get("deploy_id") or c.args.get("incident_id") or "", 40)
            what = f"{TOOL_WORDS.get(c.tool, safe(c.tool, 40))}" + (f" ({target})" if target else "")
            state = {"pending_approval": "waiting for a human decision, nothing has been run",
                     "executed": "approved and recorded (mock action)",
                     "denied": "denied by a human, not run",
                     "refused": "refused by the tool layer (invalid arguments), not run"}.get(c.status, "not run")
            lines.append(f"- {what}: {state}")

    steps = [s for s in r.plan if not s.tool][:MAX_STEPS]
    if steps:
        lines += ["", bold("Next steps")] + [f"- {safe(s.step, 220)}" for s in steps]

    lines += ["", f"Run {safe(out.run_id, 80)}. Replay: python -m triage.cli trace {safe(out.run_id, 80)}"]
    return "\n".join(lines)
