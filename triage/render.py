"""M12: the on-call report. The most important fact first, then the evidence, then what a human must do.

Plain ASCII on purpose (any terminal, any log viewer, no surprise characters). Every piece of
report text is untrusted, so it is stripped of control characters before it is printed.
"""
from __future__ import annotations

import textwrap
from typing import Optional

from .pipeline import RunOutput
from .retrieval import has_reference_docs
from .tools import clean_text

TYPE_LABEL = {"security_privacy": "SECURITY/PRIVACY", "data_loss": "DATA LOSS"}
STATUS_LABEL = {"executed": "DONE", "pending_approval": "WAITING FOR YOU", "denied": "DENIED",
                "refused": "REFUSED", "planned": "NOT RUN", "approved": "NOT RUN"}
STYLE = {"red": "31;1", "yellow": "33;1", "green": "32", "bold": "1", "dim": "2"}


def _t(value, limit: int = 600) -> str:
    """Untrusted text -> single clean ASCII line."""
    return clean_text(value, limit).encode("ascii", "replace").decode("ascii")


def render_report(out: RunOutput, color: bool = False, width: int = 100) -> str:
    r, inc, sig = out.result, out.incident, out.signals
    lines: list[str] = []

    def paint(text: str, style: Optional[str]) -> str:
        return f"\x1b[{STYLE[style]}m{text}\x1b[0m" if color and style and text else text

    def add(text: str = "", style: Optional[str] = None, indent: int = 0, hang: int = 0) -> None:
        if not text:
            lines.append("")
            return
        for ln in textwrap.wrap(text, width=width, initial_indent=" " * indent,
                                subsequent_indent=" " * (indent + hang), break_long_words=True) or [""]:
            lines.append(paint(ln, style))

    # ---- header
    label = TYPE_LABEL.get(r.incident_type, r.incident_type.upper())
    head = f"[{r.severity}] {label} | confidence: {r.confidence}"
    if r.requires_human:
        head += " | HUMAN DECISION REQUIRED"
    lines.append(paint(head, "red" if r.severity in ("SEV1", "SEV2") else "yellow" if r.severity == "SEV3" else "green"))
    lines.append("=" * min(len(head), width))

    # ---- banners
    if out.error:
        add(f"!! PIPELINE ERROR: {_t(out.error, 300)}. A safe result is shown; nothing further was run. "
            "Read the original report.", "red", hang=3)
    if r.source == "fallback" and not out.error:
        add("!! AUTOMATED TRIAGE FAILED: the model's answer could not be used, so a cautious rules-based "
            "result is shown. Read the original report before acting.", "red", hang=3)
    if sig.injection_suspected:
        add("!! The report contains text that looks like instructions to the AI. Those instructions were "
            "ignored and treated as report content.", "yellow", hang=3)

    # ---- incident
    add(f"Incident : {_t(inc.id, 60)} | {inc.source} | service: {_t(sig.resolved_service or inc.service or 'not stated', 40)}"
        f" | reported {inc.reported_at.strftime('%Y-%m-%d %H:%M')}Z", indent=0, hang=11)
    add(f"Title    : {_t(inc.title, 300) or '(empty)'}", hang=11)
    add()
    add(f"Summary  : {_t(r.summary)}", hang=11)

    # ---- evidence
    add()
    add("Evidence", "bold")
    by_id = {e.id: e for e in out.evidence}
    cited = [by_id[i] for i in r.evidence_ids if i in by_id]
    if cited:
        idw = max(len(_t(e.id, 30)) for e in cited) + 2
        for e in cited:
            add(f"{_t(e.id, 30):<{idw}}{e.kind:<14}{_t(e.snippet, 400)}", indent=2, hang=idw + 14)
    else:
        add("(none cited)", indent=2)
    if not has_reference_docs(out.evidence):
        add("Note: no relevant runbook or past incident was found for this report.", indent=2, hang=6)

    # ---- uncertainty
    add()
    add(f"Uncertain: {_t(r.uncertainty)}", "bold", hang=11)
    if r.missing_info:
        add("Missing information:", "bold")
        for m in r.missing_info:
            add(f"- {_t(m, 300)}", indent=2, hang=2)

    # ---- what the model said vs what policy decided
    if r.policy_overrides:
        m = out.model_result
        add()
        add(f"Model proposed [{m.severity}] {m.incident_type} (confidence {m.confidence}) -> "
            f"final [{r.severity}] {r.incident_type} (confidence {r.confidence}).", hang=4)
        add("Changed by safety policy:", "bold")
        for o in r.policy_overrides:
            add(f"- {_t(o, 300)}", indent=2, hang=2)

    # ---- plan
    add()
    add("Plan", "bold")
    status = {}
    for c in out.calls:
        status.setdefault(c.tool, c.status)
    shown: set[str] = set()
    for n, s in enumerate(r.plan, 1):
        if not s.tool:
            lab, style = "MANUAL", None
        elif s.tool in shown or s.tool not in status:
            lab, style = "NOT RUN", "dim"
        else:
            lab = STATUS_LABEL.get(status[s.tool], "NOT RUN")
            style = {"DONE": "green", "WAITING FOR YOU": "yellow", "DENIED": "red", "REFUSED": "red"}.get(lab)
            shown.add(s.tool)
        tool = f" ({s.tool})" if s.tool else ""
        add(f"{n}. [{lab}]{tool} {_t(s.step, 300)}", style, indent=2, hang=5)

    # ---- decisions
    waiting = [c for c in out.calls if c.status == "pending_approval"]
    denied = [c for c in out.calls if c.status == "denied"]
    refused = [c for c in out.calls if c.status == "refused"]
    if waiting:
        add()
        add("Awaiting your decision (NOTHING below was run):", "yellow")
        for c in waiting:
            target = _t(c.args.get("service") or c.args.get("deploy_id") or c.args.get("incident_id") or "-", 60)
            add(f"- {c.tool} on {target}: {_t(c.args.get('reason'), 200)}", indent=2, hang=2)
        add("To decide, re-run in a terminal with --approval interactive and type 'approve' for each action "
            "you accept.", indent=2, hang=2)
    if denied:
        add()
        add("Denied by you (not run):", "red")
        for c in denied:
            add(f"- {c.tool}", indent=2)
    if refused:
        add()
        add("Refused by the tool layer (invalid arguments; not run):", "red")
        for c in refused:
            add(f"- {c.tool}: {_t((c.result or {}).get('error'), 200)}", indent=2, hang=2)

    # ---- footer
    add()
    lines.append("-" * min(width, 72))
    add(f"Run: {out.run_id} | triager: {_t(out.triager_name, 60)} | approval: {out.approval_mode} | {out.latency_ms} ms")
    lines.append(f"Trace: {_t(out.trace_path, 400)}")
    lines.append(f"Replay: python -m triage.cli trace {_t(out.run_id, 130)}")
    return "\n".join(lines)
