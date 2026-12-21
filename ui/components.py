"""HTML for the console. Every piece of report text is untrusted, so it is cleaned and escaped here, in one place."""
from __future__ import annotations

from html import escape

from triage.approval import EFFECT
from triage.pipeline import RunOutput
from triage.retrieval import has_reference_docs
from triage.schemas import ToolCall
from triage.tools import clean_text

TYPE_WORDS = {
    "security_privacy": "Security or privacy incident", "data_loss": "Possible data loss", "outage": "Outage",
    "regression": "Likely regression after a deploy", "performance": "Performance problem", "bug": "Bug",
    "duplicate": "Duplicate of an earlier report", "unknown": "Not enough information to classify",
}
SEVERITY_WORDS = {"SEV1": "Critical", "SEV2": "Major", "SEV3": "Moderate", "SEV4": "Minor"}
TOOL_WORDS = {
    "create_ticket": "Create a ticket", "add_ticket_comment": "Comment on the original ticket",
    "page_owner": "Page the service owner", "escalate_security": "Escalate to security on-call",
    "propose_rollback": "Propose a rollback",
}
KIND_WORDS = {"runbook": "Runbook", "past_incident": "Past incident", "deployment": "Recent deploy",
              "health": "Service health", "alert": "Earlier alert"}
STATUS_WORDS = {"executed": "Done", "pending_approval": "Waiting for you", "denied": "Denied", "refused": "Refused",
                "planned": "Not run", "approved": "Not run"}
STATUS_CLASS = {"executed": "done", "pending_approval": "wait", "denied": "no", "refused": "no",
                "planned": "idle", "approved": "idle"}


def t(value, limit: int = 600) -> str:
    """Untrusted text -> clean, HTML-safe text."""
    return escape(clean_text(value, limit), quote=True)


def tag_html(out: RunOutput) -> str:
    r = out.result
    waiting = sum(c.status == "pending_approval" for c in out.calls)
    if waiting:
        line = f"{waiting} action{'s are' if waiting != 1 else ' is'} waiting for your decision. Nothing high-impact has run."
    elif r.requires_human:
        line = "A person should review this before anyone acts on it."
    else:
        line = "No high-impact action is proposed."
    return (
        f'<div class="tag sev-{t(r.severity, 4)}" role="region" aria-label="Triage result">'
        f'<div class="band"><span class="sev">{t(r.severity, 4)}</span><span class="sevword">{t(SEVERITY_WORDS.get(r.severity), 12)}</span></div>'
        f'<div class="verdict"><h2>{t(TYPE_WORDS.get(r.incident_type, r.incident_type), 60)}</h2>'
        f'<p class="meta">Confidence {t(r.confidence, 8)}. Source: {"the language model" if r.source == "llm" else "offline rules" if r.source == "rules" else "safe fallback"}.</p>'
        f'<p class="human{" needed" if r.requires_human else ""}">{escape(line)}</p></div></div>')


def banners_html(out: RunOutput) -> str:
    items = []
    if out.error:
        items.append(("bad", f"The triage pipeline hit an internal error ({t(out.error, 200)}). A safe result is shown and nothing "
                             "further was run. Read the original report."))
    elif out.result.source == "fallback":
        items.append(("bad", "Automated triage failed, so a cautious rules-based result is shown. Read the original report before acting."))
    if out.signals.injection_suspected:
        items.append(("warn", "The report contains text that looks like instructions to the AI. Those instructions were ignored and "
                              "treated as report content."))
    return "".join(f'<div class="note {k}" role="status">{m}</div>' for k, m in items)


def summary_html(out: RunOutput) -> str:
    inc = out.incident
    svc = out.signals.resolved_service or inc.service or "service not stated"
    return (f'<p class="summary">{t(out.result.summary)}</p>'
            f'<p class="fine">{t(inc.id, 60)}: {t(inc.title, 200) or "(no title)"}. {t(svc, 40)}, {escape(inc.source.replace("_", " "))}, '
            f'reported {inc.reported_at.strftime("%d %b %H:%M")} UTC.</p>')


def evidence_html(out: RunOutput) -> str:
    by_id = {e.id: e for e in out.evidence}
    cited = [by_id[i] for i in out.result.evidence_ids if i in by_id]
    rows = [f'<li class="ev k-{t(e.kind, 16)}"><div class="evh"><b>{t(e.id, 40)}</b><span>{KIND_WORDS.get(e.kind, "Source")}</span></div>'
            f'<p>{t(e.snippet, 500)}</p></li>' for e in cited]
    if not rows:
        rows = ['<li class="ev empty"><p>Nothing was cited. The assistant is not claiming a source for this result.</p></li>']
    extra = "" if has_reference_docs(out.evidence) else '<p class="fine">No relevant runbook or past incident was found for this report.</p>'
    return f'<ul class="evidence">{"".join(rows)}</ul>{extra}'


def unknowns_html(out: RunOutput) -> str:
    r = out.result
    miss = "".join(f"<li>{t(m, 300)}</li>" for m in r.missing_info)
    return (f'<p class="uncertain">{t(r.uncertainty)}</p>'
            + (f'<p class="fine">To firm this up, find out:</p><ul class="ask">{miss}</ul>' if miss else ""))


def changes_html(out: RunOutput) -> str:
    r, m = out.result, out.model_result
    if not r.policy_overrides:
        return ""
    chip = lambda sev, typ: f'<span class="chip sev-{t(sev, 4)}">{t(sev, 4)}</span> {t(TYPE_WORDS.get(typ, typ), 60)}'
    over = "".join(f"<li>{t(o, 300)}</li>" for o in r.policy_overrides)
    return (f'<div class="changes"><p><b>The safety rules changed this result.</b> The model proposed {chip(m.severity, m.incident_type)}; '
            f'the final result is {chip(r.severity, r.incident_type)}. Code can only raise urgency, never lower it.</p>'
            f'<ul>{over}</ul></div>')


def plan_html(out: RunOutput) -> str:
    status = {}
    for c in out.calls:
        status.setdefault(c.tool, c)
    shown: set[str] = set()
    rows = []
    for s in out.result.plan:
        if not s.tool:
            cls, word = "manual", "Manual step"
        elif s.tool in shown or s.tool not in status:
            cls, word = "idle", "Not run"
        else:
            st = status[s.tool].status
            cls, word = STATUS_CLASS.get(st, "idle"), STATUS_WORDS.get(st, "Not run")
            shown.add(s.tool)
        tool = f'<span class="tool">{t(TOOL_WORDS.get(s.tool, s.tool), 60)}</span>' if s.tool else ""
        rows.append(f'<li class="step {cls}"><div class="sh"><span class="state">{word}</span>{tool}</div><p>{t(s.step, 300)}</p></li>')
    return f'<ol class="plan">{"".join(rows)}</ol>'


def slip_html(call: ToolCall, out: RunOutput) -> str:
    """What the person reads before deciding: same facts as the terminal approval card."""
    a, r = call.args, out.result
    target = ", ".join(f"{k.replace('_', ' ')} {t(a[k], 60)}" for k in ("service", "deploy_id", "ticket_id") if a.get(k)) or "the incident itself"
    return (f'<div class="slip"><p class="slip-title">{t(TOOL_WORDS.get(call.tool, call.tool), 60)}'
            f'<span class="impact">high impact</span></p>'
            f'<dl><dt>Target</dt><dd>{target}</dd>'
            f'<dt>Why</dt><dd>{t(a.get("reason"), 300) or "-"}</dd>'
            f'<dt>Evidence</dt><dd>{", ".join(t(e, 40) for e in r.evidence_ids) or "none cited"}</dd>'
            f'<dt>Not sure about</dt><dd>{t(r.uncertainty, 300) or "-"}</dd>'
            f'<dt>Missing</dt><dd>{" / ".join(t(m, 100) for m in r.missing_info[:3]) or "-"}</dd>'
            f'<dt>Effect</dt><dd>{t(EFFECT.get(call.tool, "Mock action"), 200)}</dd></dl></div>')


def decided_html(call: ToolCall) -> str:
    word = STATUS_WORDS.get(call.status, call.status)
    detail = ""
    if call.status == "executed" and call.result:
        detail = f' Record {t(call.result.get("id"), 40)} written.'
    return f'<p class="decided {STATUS_CLASS.get(call.status, "idle")}"><b>{t(TOOL_WORDS.get(call.tool, call.tool), 60)}:</b> {word}.{detail}</p>'


def status_dot(status: str) -> str:
    return {"healthy": "Healthy", "degraded": "Degraded", "down": "Down"}.get(status, status)
