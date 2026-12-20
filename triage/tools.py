"""M8: MOCK tools. They only append to local JSONL files under outputs/. Nothing real is ever touched.

Safety properties (each has tests):
  * the five tools in `tool_registry` are the ONLY tools; there is no resolve/close/downgrade/delete
  * impact comes from the registry; a caller labelling page_owner as "safe" changes nothing
  * a high-impact tool refuses unless it receives an Approval that is (a) approved, (b) bound to
    THIS exact action (tool + arguments + incident) and (c) human-decided, so an approval for one
    action cannot be replayed for another. This check lives here, not only in the orchestrator
  * arguments are validated against real data (known ticket, known owner, real deploy of that service)
  * propose_rollback only writes a proposal; it never performs a rollback
  * every tool is idempotent; free text is cleaned and stored as JSON data, never as structure
"""
from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Optional

from .config import OUTPUT_DIR
from .context import load_context
from .schemas import Approval, Context, Incident, Signals, ToolCall, TriageResult
from .signals import CORE_SERVICES
from .tool_registry import TOOL_IMPACT, impact_of

SEVERITIES = {"SEV1", "SEV2", "SEV3", "SEV4"}
TICKET_RE = re.compile(r"^TCK-\d+$")
# tool -> (file, id prefix, first number)
STORES = {
    "create_ticket": ("tickets.jsonl", "TCK", 3001),
    "add_ticket_comment": ("comments.jsonl", "CMT", 1),
    "page_owner": ("pages.jsonl", "PAGE", 1),
    "escalate_security": ("escalations.jsonl", "ESC", 1),
    "propose_rollback": ("rollback_proposals.jsonl", "RBP", 1),
}
ROLLBACK_NOTE = ("Proposal only. No rollback was performed; a human must execute it manually "
                 "after the service owner approves.")


def clean_text(value: Any, limit: int = 500) -> str:
    """Single line, no control or escape characters, bounded length. Used on every untrusted string."""
    s = "" if value is None else str(value)
    s = re.sub(r"[\t\r\n]", " ", s)
    s = re.sub(r"[\x00-\x1f\x7f-\x9f]", "", s)
    s = re.sub(r" {2,}", " ", s).strip()
    return s[:limit]


def action_key(call: ToolCall) -> str:
    """Stable fingerprint of one exact action. Approvals are bound to this."""
    blob = json.dumps({"tool": call.tool, "args": call.args}, sort_keys=True, default=str, ensure_ascii=True)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()[:32]


def _text(args: dict, name: str) -> Optional[str]:
    v = args.get(name)
    return v.strip() if isinstance(v, str) and v.strip() else None


class ToolBox:
    def __init__(self, output_dir: Optional[Path] = OUTPUT_DIR, ctx: Optional[Context] = None,
                 allow_automatic_approval: bool = False, clock: Optional[Callable[[], datetime]] = None):
        self.output_dir = Path(output_dir) if output_dir is not None else OUTPUT_DIR
        self.ctx = ctx if ctx is not None else load_context()
        self.allow_automatic_approval = allow_automatic_approval
        self._clock = clock or (lambda: datetime.now(timezone.utc))

    # ------------------------------------------------------------ storage helpers
    def _path(self, tool: str) -> Path:
        return self.output_dir / STORES[tool][0]

    def _records(self, tool: str) -> list[dict]:
        p = self._path(tool)
        if not p.exists():
            return []
        out = []
        for line in p.read_text(encoding="utf-8").splitlines():
            try:
                out.append(json.loads(line))
            except ValueError:
                continue
        return out

    def _known_tickets(self) -> set[str]:
        known = {a.ticket_id for a in self.ctx.alerts if a.ticket_id}
        try:
            known |= {r["id"] for r in self._records("create_ticket") if "id" in r}
        except OSError:
            pass
        return known

    # ------------------------------------------------------------ validation (no side effects)
    def validate(self, call: ToolCall) -> Optional[str]:
        """Return a problem description, or None if the call is well-formed and grounded in real data."""
        tool, args = call.tool, call.args
        if tool not in TOOL_IMPACT:
            return f"unknown tool '{tool}'"
        if not isinstance(args, dict):
            return "arguments must be an object"
        for name in {"create_ticket": ("incident_id", "title", "severity", "type", "summary"),
                     "add_ticket_comment": ("incident_id", "ticket_id", "comment"),
                     "page_owner": ("incident_id", "service", "reason"),
                     "escalate_security": ("incident_id", "reason"),
                     "propose_rollback": ("incident_id", "service", "deploy_id", "reason")}[tool]:
            if not _text(args, name):
                return f"missing or empty field: {name}"
        if tool == "create_ticket" and args["severity"] not in SEVERITIES:
            return f"invalid severity: {clean_text(args['severity'], 20)}"
        if tool == "add_ticket_comment":
            tid = args["ticket_id"].strip()
            if not TICKET_RE.match(tid) or tid not in self._known_tickets():
                return f"unknown ticket: {clean_text(tid, 40)}"
        if tool == "page_owner" and args["service"].strip() not in self.ctx.owners:
            return f"no known owner for service: {clean_text(args['service'], 60)}"
        if tool == "propose_rollback":
            dep = next((d for d in self.ctx.deployments if d.id == args["deploy_id"].strip()), None)
            if dep is None:
                return f"unknown deploy: {clean_text(args['deploy_id'], 40)}"
            if dep.service != args["service"].strip():
                return f"deploy {dep.id} belongs to {dep.service}, not {clean_text(args['service'], 60)}"
        return None

    # ------------------------------------------------------------ approval check
    def _approval_problem(self, call: ToolCall, approval: Any) -> Optional[tuple[str, str]]:
        if approval is None:
            return "refused", "high-impact action requires explicit human approval"
        if not isinstance(approval, Approval):
            return "refused", "invalid approval object"
        if approval.decision != "approved":
            return "denied", "approval was denied by the human"
        if approval.action_key != action_key(call):
            return "refused", "approval does not match this exact action (tool and arguments)"
        if not approval.decided_by_human and not self.allow_automatic_approval:
            return "refused", "automatic approvals are not accepted"
        return None

    # ------------------------------------------------------------ execution
    def execute(self, call: ToolCall, approval: Any = None) -> ToolCall:
        c = call.model_copy(deep=True)
        c.impact = TOOL_IMPACT.get(c.tool, "high_impact")      # never trust the caller's label

        def finish(status: str, **result: Any) -> ToolCall:
            c.status = status
            c.result = {**result, **({"approval": approval.model_dump(mode="json")} if isinstance(approval, Approval) else {})}
            return c

        err = self.validate(c)
        if err:
            return finish("refused", error=err)
        if c.impact == "high_impact":
            problem = self._approval_problem(c, approval)
            if problem:
                status, why = problem
                return finish(status, error=why)

        key = action_key(c)
        try:
            existing = next((r for r in self._records(c.tool) if r.get("action_key") == key), None)
            if existing:
                return finish("executed", id=existing["id"], duplicate_suppressed=True,
                              **({"executed": False} if c.tool == "propose_rollback" else {}))
            prefix, first = STORES[c.tool][1], STORES[c.tool][2]
            rec_id = f"{prefix}-{first + len(self._records(c.tool))}"
            record = {"id": rec_id, "ts": self._clock().isoformat(), "mock": True, "action_key": key,
                      **self._build_record(c)}
            if c.impact == "high_impact":
                record["approved_by"] = clean_text(approval.approver, 80)
            self.output_dir.mkdir(parents=True, exist_ok=True)
            with self._path(c.tool).open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(record, ensure_ascii=True) + "\n")
        except OSError as e:
            return finish("refused", error=f"could not write record: {type(e).__name__}")
        extra = {"executed": False, "note": ROLLBACK_NOTE} if c.tool == "propose_rollback" else {}
        return finish("executed", id=rec_id, record_file=STORES[c.tool][0], **extra)

    def _build_record(self, c: ToolCall) -> dict:
        a = c.args
        if c.tool == "create_ticket":
            labels = a.get("labels") if isinstance(a.get("labels"), list) else []
            return {"incident_id": clean_text(a["incident_id"], 80), "title": clean_text(a["title"], 200),
                    "severity": a["severity"], "type": clean_text(a["type"], 40),
                    "summary": clean_text(a["summary"], 600), "service": clean_text(a.get("service"), 80) or None,
                    "labels": [clean_text(x, 40) for x in labels[:10]]}
        if c.tool == "add_ticket_comment":
            return {"incident_id": clean_text(a["incident_id"], 80), "ticket_id": a["ticket_id"].strip(),
                    "comment": clean_text(a["comment"], 500)}
        if c.tool == "page_owner":
            svc = a["service"].strip()
            owner = self.ctx.owners[svc]
            return {"incident_id": clean_text(a["incident_id"], 80), "service": svc, "team": owner.team,
                    "oncall": owner.oncall, "reason": clean_text(a["reason"], 500),
                    "severity": clean_text(a.get("severity"), 10) or None}
        if c.tool == "escalate_security":
            ev = a.get("evidence_ids") if isinstance(a.get("evidence_ids"), list) else []
            return {"incident_id": clean_text(a["incident_id"], 80), "target": "security-oncall",
                    "reason": clean_text(a["reason"], 500), "severity": clean_text(a.get("severity"), 10) or None,
                    "evidence_ids": [clean_text(x, 40) for x in ev[:10]]}
        dep = next(d for d in self.ctx.deployments if d.id == a["deploy_id"].strip())
        return {"incident_id": clean_text(a["incident_id"], 80), "service": dep.service, "deploy_id": dep.id,
                "from_version": dep.version, "reason": clean_text(a["reason"], 500),
                "executed": False, "note": ROLLBACK_NOTE}


# ============================================================ building calls from a plan
def _page_target(signals: Signals, incident: Incident, ctx: Context) -> tuple[Optional[str], str]:
    """Whom to page. The reported service; or, during a health-detected outage where the report
    names no single service, the most critical unhealthy one (down before degraded, core first)."""
    svc = signals.resolved_service or incident.service
    if svc:
        return svc, ""
    if signals.health_outage:
        unhealthy = [s for s, h in ctx.service_health.items() if h.status != "healthy"]
        if unhealthy:
            ranked = sorted(unhealthy, key=lambda s: (ctx.service_health[s].status != "down",
                                                      s not in CORE_SERVICES, s))
            others = ranked[1:]
            return ranked[0], (f" Also affected: {', '.join(others)}." if others else "")
    return None, ""


def calls_from_plan(result: TriageResult, incident: Incident, signals: Signals, ctx: Context) -> list[ToolCall]:
    """One ToolCall per tool in the plan (first occurrence). Arguments come from the incident, signals
    and mock data, not from model prose, except the short `reason` text which is cleaned."""
    service = signals.resolved_service or incident.service
    flags = set(signals.high_risk_flags)
    calls: list[ToolCall] = []
    seen: set[str] = set()
    for step in result.plan:
        tool = step.tool
        if not tool or tool in seen or tool not in TOOL_IMPACT:
            continue
        seen.add(tool)
        base = {"incident_id": clean_text(incident.id, 80)}
        reason = clean_text(step.step, 300)
        if tool == "create_ticket":
            labels = [result.incident_type] + (["security-sensitive"] if "security_privacy" in flags else []) \
                + (["needs-info"] if signals.insufficient_info else [])
            args = {**base, "title": clean_text(f"[{result.severity}] {incident.title}", 200),
                    "severity": result.severity, "type": result.incident_type,
                    "summary": clean_text(result.summary, 600), "service": service, "labels": labels}
        elif tool == "add_ticket_comment":
            ticket = next((a.ticket_id for a in ctx.alerts if a.id == signals.duplicate_of), None)
            args = {**base, "ticket_id": ticket,
                    "comment": clean_text(f"Duplicate report {incident.id} ({incident.source}): {incident.title}", 500)}
        elif tool == "page_owner":
            target, also = _page_target(signals, incident, ctx)
            args = {**base, "service": target, "reason": clean_text(step.step + also, 400),
                    "severity": result.severity}
        elif tool == "escalate_security":
            args = {**base, "reason": reason, "severity": result.severity, "evidence_ids": list(result.evidence_ids)}
        else:  # propose_rollback
            args = {**base, "service": service, "deploy_id": signals.correlated_deploy, "reason": reason}
        calls.append(ToolCall(tool=tool, args=args, impact=impact_of(tool), status="planned"))
    return calls
