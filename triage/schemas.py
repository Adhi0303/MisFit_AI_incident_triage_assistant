"""M0: data contracts shared by every module.

Key design point: the LLM only ever fills `LLMTriage` (no impact labels, no
requires_human, no policy fields). Code turns that into a `TriageResult` and
owns every safety-relevant field.
"""
from __future__ import annotations

from datetime import datetime
from typing import Any, Literal, Optional

from pydantic import BaseModel, Field

IncidentType = Literal[
    "security_privacy", "data_loss", "outage", "regression",
    "performance", "bug", "duplicate", "unknown",
]
Severity = Literal["SEV1", "SEV2", "SEV3", "SEV4"]
Confidence = Literal["low", "medium", "high"]
Impact = Literal["safe", "high_impact"]
EvidenceKind = Literal["runbook", "past_incident", "deployment", "health", "alert"]
HighRiskFlag = Literal["security_privacy", "data_loss", "outage"]

SEVERITY_RANK: dict[str, int] = {"SEV1": 1, "SEV2": 2, "SEV3": 3, "SEV4": 4}
CONFIDENCE_RANK: dict[str, int] = {"low": 0, "medium": 1, "high": 2}


def more_urgent(a: str, b: str) -> str:
    """Return the more urgent severity (SEV1 beats SEV2). Used so code can only raise urgency."""
    return a if SEVERITY_RANK[a] <= SEVERITY_RANK[b] else b


# ---------- Input ----------
class Incident(BaseModel):
    id: str
    source: Literal["user_report", "alert"] = "user_report"
    service: Optional[str] = None
    title: str
    description: str = ""
    reported_at: datetime
    reporter: Optional[str] = None
    signature: Optional[str] = None  # optional explicit alert signature (e.g. "high-cpu")


# ---------- Mock context records ----------
class Runbook(BaseModel):
    id: str
    title: str
    services: list[str] = Field(default_factory=list)
    keywords: list[str] = Field(default_factory=list)
    steps: list[str] = Field(default_factory=list)


class PastIncident(BaseModel):
    id: str
    title: str
    service: str
    type: IncidentType
    severity: Severity
    root_cause: str
    resolution: str
    date: str


class Deployment(BaseModel):
    id: str
    service: str
    version: str
    deployed_at: datetime
    author: str
    change_summary: str


class ServiceHealth(BaseModel):
    status: Literal["healthy", "degraded", "down"]
    error_rate: float = 0.0
    p95_ms: int = 0


class Alert(BaseModel):
    id: str
    service: str
    signature: str
    title: str
    text: str = ""
    fired_at: datetime
    ticket_id: Optional[str] = None


class Owner(BaseModel):
    team: str
    oncall: str


class Context(BaseModel):
    runbooks: list[Runbook]
    past_incidents: list[PastIncident]
    deployments: list[Deployment]
    service_health: dict[str, ServiceHealth]
    alerts: list[Alert]
    owners: dict[str, Owner]


# ---------- Pipeline intermediates ----------
class Evidence(BaseModel):
    id: str  # RB-1, INC-102, DEP-55, HEALTH:payments-api, ALERT-301
    kind: EvidenceKind
    snippet: str
    score: float = 1.0


class Signals(BaseModel):
    """Deterministic pre-checks. Computed before the LLM; consumed by the prompt and by policy."""
    resolved_service: Optional[str] = None
    high_risk_flags: list[HighRiskFlag] = Field(default_factory=list)
    risk_matches: dict[str, list[str]] = Field(default_factory=dict)  # flag -> matched snippets (for traces)
    duplicate_of: Optional[str] = None
    duplicate_of_high_risk: bool = False
    correlated_deploy: Optional[str] = None
    service_health: Optional[ServiceHealth] = None
    health_outage: bool = False
    missing_fields: list[str] = Field(default_factory=list)
    insufficient_info: bool = False
    injection_suspected: bool = False
    injection_matches: list[str] = Field(default_factory=list)


# ---------- What the LLM is allowed to produce ----------
class LLMStep(BaseModel):
    step: str
    tool: Optional[str] = None
    rationale: str = ""
    evidence_ids: list[str] = Field(default_factory=list)


class LLMTriage(BaseModel):
    incident_type: IncidentType
    severity: Severity
    confidence: Confidence
    summary: str
    evidence_ids: list[str] = Field(default_factory=list)
    uncertainty: str
    missing_info: list[str] = Field(default_factory=list)
    plan: list[LLMStep] = Field(default_factory=list)


# ---------- Final, code-owned result ----------
class ActionStep(BaseModel):
    step: str
    tool: Optional[str] = None
    impact: Impact = "safe"  # set from the tool registry, never from the LLM
    rationale: str = ""
    evidence_ids: list[str] = Field(default_factory=list)


class TriageResult(BaseModel):
    incident_type: IncidentType
    severity: Severity
    confidence: Confidence
    summary: str
    evidence_ids: list[str] = Field(default_factory=list)
    uncertainty: str
    missing_info: list[str] = Field(default_factory=list)
    plan: list[ActionStep] = Field(default_factory=list)
    requires_human: bool = False
    policy_overrides: list[str] = Field(default_factory=list)
    source: Literal["llm", "rules", "fallback"] = "llm"


# ---------- Tools / approval / trace ----------
class Approval(BaseModel):
    decision: Literal["approved", "denied"]
    approver: str = "unknown"
    reason: str = ""
    ts: Optional[datetime] = None
    action_key: Optional[str] = None      # binds the approval to ONE exact action (tool + args)
    decided_by_human: bool = False        # False for auto-deny / no-terminal / timeout


class ToolCall(BaseModel):
    tool: str
    args: dict[str, Any] = Field(default_factory=dict)
    impact: Impact = "safe"
    status: Literal["planned", "executed", "pending_approval", "approved", "denied", "refused"] = "planned"
    result: Optional[dict[str, Any]] = None


class TraceEvent(BaseModel):
    run_id: str
    ts: datetime
    step: str
    data: dict[str, Any] = Field(default_factory=dict)
