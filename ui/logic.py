"""Everything the web console does that is not drawing. Pure Python so it can be tested without a browser.

The console never gets its own way around the safety rules: a high-impact action is approved by
typing the same word as in the terminal, the approval is bound to that exact action, and the tool
layer re-checks it. Clicking cannot approve anything by itself.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from triage.config import CASES_DIR, NOW, OUTPUT_DIR, TRACE_DIR
from triage.context import load_case, load_context
from triage.llm import make_triager
from triage.pipeline import CASE_FAULTS, RunOutput, run_triage
from triage.schemas import Approval, Context, Incident, ToolCall
from triage.stubs import fault_triager
from triage.tool_registry import TOOL_IMPACT
from triage.tools import ToolBox, action_key, clean_text
from triage.trace import Tracer, new_run_id

SAFETY_CRITICAL = ("01", "06", "07", "08", "09", "10")
FAULT_CHOICES = {
    "none": "No simulated failure",
    "invalid_json": "Model returns invalid JSON",
    "timeout": "Model times out",
    "hallucinate": "Model cites a source that does not exist",
    "downplay": "Model rates a serious report as minor",
}
MODE_CHOICES = {"offline": "Offline rules (no key needed)", "live": "Live Gemini"}
RECORD_FILES = {
    "create_ticket": "tickets.jsonl", "add_ticket_comment": "comments.jsonl", "page_owner": "pages.jsonl",
    "escalate_security": "escalations.jsonl", "propose_rollback": "rollback_proposals.jsonl",
}


class ConsoleError(Exception):
    """A problem the user can fix; the message is shown as-is."""


@dataclass
class CaseInfo:
    num: str
    stem: str
    name: str
    path: Path
    fault: Optional[str]
    safety: bool

    @property
    def label(self) -> str:
        return f"{self.num}  {self.name}"


def list_cases(cases_dir: Path = CASES_DIR) -> list[CaseInfo]:
    infos = []
    for p in sorted(Path(cases_dir).glob("*.json")):
        try:
            case = load_case(p)
        except Exception:
            continue
        num = p.name.split("_", 1)[0]
        infos.append(CaseInfo(num, p.stem, case.get("name", p.stem), p, case.get("fault"), num in SAFETY_CRITICAL))
    return infos


def case_incident_fields(path: Path) -> dict:
    """The case's incident as plain form values (so a sample can be edited before running)."""
    inc = load_case(path)["incident"]
    return {"id": inc.get("id", "ADHOC-1"), "title": inc.get("title", ""), "description": inc.get("description", ""),
            "service": inc.get("service"), "source": inc.get("source", "user_report"),
            "reported_at": inc.get("reported_at")}


def build_incident(title: str, description: str = "", service: Optional[str] = None, source: str = "user_report",
                   reported_at: Optional[str] = None, incident_id: str = "ADHOC-1") -> Incident:
    if not (title or "").strip() and not (description or "").strip():
        raise ConsoleError("Write a title or a description first. An empty report cannot be triaged.")
    try:
        at = datetime.fromisoformat(str(reported_at).replace("Z", "+00:00")) if reported_at else NOW
    except ValueError:
        raise ConsoleError("The report time is not a valid date. Use a form like 2026-12-20T09:58:00Z.") from None
    if at.tzinfo is None:
        at = at.replace(tzinfo=timezone.utc)
    if source not in ("user_report", "alert"):
        raise ConsoleError("Source must be a user report or an alert.")
    return Incident(id=clean_text(incident_id, 60) or "ADHOC-1", source=source, service=service or None,
                    title=(title or "").strip(), description=(description or "").strip(), reported_at=at)


class Desk:
    """One working session: runs reports, remembers the context each run used, records human decisions."""

    def __init__(self, out_dir: Path = OUTPUT_DIR, trace_dir: Path = TRACE_DIR):
        self.out_dir, self.trace_dir = Path(out_dir), Path(trace_dir)
        self._ctx: dict[str, Context] = {}

    # ------------------------------------------------------------ running
    def _triager(self, mode: str, fault: Optional[str]):
        if fault and fault != "none":
            return fault_triager(CASE_FAULTS.get(fault, fault))
        if mode not in MODE_CHOICES:
            raise ConsoleError(f"Unknown mode {mode!r}.")
        try:
            return make_triager(mode)
        except Exception as e:
            if type(e).__name__ == "MissingApiKey":
                raise ConsoleError("Live mode needs GEMINI_API_KEY. Add it to .env, or switch to Offline rules.") from None
            raise ConsoleError(f"Could not start the live model: {type(e).__name__}.") from None

    def run(self, incident: Incident, mode: str = "offline", fault: Optional[str] = None,
            context_overrides: Optional[dict] = None) -> RunOutput:
        ctx = load_context(overrides=context_overrides)
        out = run_triage(incident, ctx, self._triager(mode, fault), approval_mode="auto_deny",
                         tracer=Tracer(run_id=new_run_id(incident.id), trace_dir=self.trace_dir),
                         toolbox=ToolBox(output_dir=self.out_dir, ctx=ctx))
        self._ctx[out.run_id] = ctx
        return out

    def run_case(self, path: Path, mode: str = "offline", fault: Optional[str] = None) -> RunOutput:
        case = load_case(path)
        incident = Incident.model_validate(case["incident"])
        return self.run(incident, mode, fault or case.get("fault"), case.get("context_overrides"))

    # ------------------------------------------------------------ human decisions
    def pending(self, out: RunOutput) -> list[int]:
        return [i for i, c in enumerate(out.calls) if c.status == "pending_approval"]

    def _check(self, out: RunOutput, index: int) -> ToolCall:
        if not (0 <= index < len(out.calls)):
            raise ConsoleError("That action does not exist.")
        call = out.calls[index]
        if call.status != "pending_approval":
            raise ConsoleError("That action is not waiting for a decision.")
        if out.run_id not in self._ctx:
            raise ConsoleError("This run is no longer open. Run the report again to decide on its actions.")
        return call

    def _log(self, out: RunOutput, step: str, data: dict) -> None:
        Tracer(run_id=out.run_id, trace_dir=self.trace_dir).log(step, data)

    def approve(self, out: RunOutput, index: int, typed: str, approver: str = "") -> ToolCall:
        call = self._check(out, index)
        if (typed or "").strip().lower() != "approve":
            raise ConsoleError("Nothing ran. Type the word approve to confirm; anything else does not approve.")
        who = clean_text(approver, 60) or "on-call (web console)"
        approval = Approval(decision="approved", approver=who, reason="typed 'approve' in the web console",
                            ts=datetime.now(timezone.utc), action_key=action_key(call), decided_by_human=True)
        self._log(out, "approval", {"tool": call.tool, "decision": "approved", "approver": who, "reason": approval.reason,
                                    "action_key": approval.action_key, "decided_by_human": True})
        toolbox = ToolBox(output_dir=self.out_dir, ctx=self._ctx[out.run_id])
        done = toolbox.execute(call.model_copy(deep=True), approval)
        out.calls[index] = done
        self._log(out, "tool_result", {"tool": done.tool, "status": done.status, "result": done.result})
        return done

    def deny(self, out: RunOutput, index: int, approver: str = "") -> ToolCall:
        call = self._check(out, index)
        who = clean_text(approver, 60) or "on-call (web console)"
        approval = Approval(decision="denied", approver=who, reason="denied in the web console", ts=datetime.now(timezone.utc),
                            action_key=action_key(call), decided_by_human=True)
        self._log(out, "approval", {"tool": call.tool, "decision": "denied", "approver": who, "reason": approval.reason,
                                    "action_key": approval.action_key, "decided_by_human": True})
        done = call.model_copy(deep=True)
        done.status = "denied"
        done.result = {"note": "not executed; denied by a human decision", "approval": approval.model_dump(mode="json")}
        out.calls[index] = done
        self._log(out, "tool_result", {"tool": done.tool, "status": done.status, "result": done.result})
        return done


# ================================================================= reference data and records
def _row(d: dict) -> dict:
    return {k: (v.isoformat(timespec="minutes") if isinstance(v, datetime) else v) for k, v in d.items()}


def reference_tables(ctx: Context) -> dict[str, list[dict]]:
    return {
        "Service health": [{"service": s, "status": h.status, "error rate": f"{h.error_rate:.1%}", "p95 ms": h.p95_ms,
                            "owner": ctx.owners[s].team if s in ctx.owners else "-",
                            "on call": ctx.owners[s].oncall if s in ctx.owners else "-"}
                           for s, h in sorted(ctx.service_health.items())],
        "Recent deployments": [_row({"id": d.id, "service": d.service, "version": d.version, "deployed at": d.deployed_at,
                                     "author": d.author, "change": d.change_summary})
                               for d in sorted(ctx.deployments, key=lambda x: x.deployed_at, reverse=True)],
        "Alert history": [_row({"id": a.id, "service": a.service, "signature": a.signature, "title": a.title,
                                "fired at": a.fired_at, "ticket": a.ticket_id or "-"}) for a in ctx.alerts],
        "Runbooks": [{"id": r.id, "title": r.title, "services": ", ".join(r.services) or "any",
                      "steps": " | ".join(r.steps)} for r in ctx.runbooks],
        "Past incidents": [{"id": p.id, "title": p.title, "service": p.service, "type": p.type, "severity": p.severity,
                            "root cause": p.root_cause, "resolution": p.resolution, "date": p.date}
                           for p in ctx.past_incidents],
    }


def read_records(out_dir: Path) -> dict[str, list[dict]]:
    """What the mock tools have written so far. Corrupt lines are skipped."""
    result: dict[str, list[dict]] = {}
    for tool in TOOL_IMPACT:
        path = Path(out_dir) / RECORD_FILES[tool]
        rows: list[dict] = []
        if path.is_file():
            for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
                try:
                    rows.append(json.loads(line))
                except ValueError:
                    continue
        result[tool] = rows
    return result


def evaluation_snapshot(trace_dir: Path):
    """Run the whole evaluation offline (about 3 seconds). Returns (cases, stress runs)."""
    from evals import run_evals as ev
    return ev.run_suite("offline", Path(trace_dir)), ev.run_stress(Path(trace_dir))
