"""M5: the triagers. Both return the model's draft as JSON text; M6 validates it.

* RulesTriager  - deterministic, offline, always works. Turns M3 signals + M4 evidence into a draft
                  with templates. Also the safe fallback when the LLM fails.
* GeminiTriager - asks Gemini for the same JSON shape. Retries rate limits, never logs the API key.

Neither executes anything. A triager only PROPOSES; code (M7) and a human (M9) decide.
"""
from __future__ import annotations

import json
import os
import re
import time
from typing import Any, Callable, Iterable, Optional, Protocol

from .config import ROOT
from .prompts import SYSTEM_PROMPT, build_user_prompt
from .schemas import Evidence, Incident, LLMStep, LLMTriage, Signals
from .signals import incident_text, normalize

DEFAULT_GEMINI_MODEL = "gemini-3.1-flash-lite"
RETRYABLE_CODES = {429, 500, 502, 503, 504}


class TriagerError(RuntimeError):
    """A triager could not produce a reply (network, quota, empty response...)."""


class MissingApiKey(RuntimeError):
    pass


class Triager(Protocol):
    name: str
    source: str  # "llm" | "rules"

    def triage(self, incident: Incident, signals: Signals, evidence: list[Evidence],
               feedback: Optional[str] = None) -> Any: ...


# ============================================================ rules triager
_PERF = re.compile(r"\b(?:slow\w*|latency|cpu|memory|time(?:d)? ?outs?|spike|lag\w*)\b")
_CROSS = re.compile(r"another|someone else|somebody else|other|cross|tenant|pii|breach|ssn|card")

QUESTIONS = {
    "service": "Which service or feature is affected?",
    "symptoms": "What exactly is failing? Include any error message or code.",
    "scope": "How many users or requests are affected, and in which regions?",
    "start_time": "When did it start, and was there a recent change or deploy?",
    "reproduction": "What steps reproduce the problem?",
}
TYPE_QUESTIONS = {
    "security_privacy": "What data is exposed, to whom, and since when?",
    "data_loss": "Which tables or records are affected, and what is the last known good backup?",
    "outage": "Which services and regions are affected, and is it still getting worse?",
}


def _short(text: str, n: int = 120) -> str:
    return re.sub(r"\s+", " ", text).strip()[:n]


class RulesTriager:
    """Offline triage from signals + evidence. Humble by design: never 'high' confidence."""
    name = "rules"
    source = "rules"

    # ---- decisions
    @staticmethod
    def classify(incident: Incident, signals: Signals) -> str:
        flags = signals.high_risk_flags
        for flag in ("security_privacy", "data_loss", "outage"):   # most sensitive first
            if flag in flags:
                return flag
        has_symptom = "symptoms" not in signals.missing_fields
        if signals.duplicate_of:
            return "duplicate"
        if signals.correlated_deploy and has_symptom:
            return "regression"
        if signals.insufficient_info:
            return "unknown"
        if _PERF.search(normalize(incident_text(incident))):
            return "performance"
        return "bug"

    @staticmethod
    def severity(t: str, signals: Signals) -> str:
        status = signals.service_health.status if signals.service_health else "healthy"
        unhealthy = status != "healthy"
        if t == "security_privacy":
            hits = " ".join(signals.risk_matches.get("security_privacy", []))
            return "SEV1" if (_CROSS.search(hits) or signals.duplicate_of_high_risk) else "SEV2"
        if t == "outage":
            return "SEV1"
        if t == "data_loss":
            return "SEV2"
        if t == "regression":
            return "SEV2" if unhealthy else "SEV3"
        if t == "duplicate":
            return "SEV3" if unhealthy else "SEV4"
        if t == "performance":
            return "SEV2" if status == "down" else "SEV3"
        if t == "bug":
            return "SEV2" if status == "down" else ("SEV3" if unhealthy else "SEV4")
        return "SEV3"  # unknown

    # ---- text
    @staticmethod
    def _summary(t: str, incident: Incident, signals: Signals) -> str:
        title = _short(incident.title)
        return {
            "security_privacy": f"Possible security/privacy incident: {title}. Treat as sensitive until a human confirms scope.",
            "data_loss": f"Possible data loss: {title}. Treat as sensitive until a human confirms what is affected.",
            "outage": f"Possible widespread outage: {title}.",
            "regression": f"Likely regression after deploy {signals.correlated_deploy}: {title}.",
            "duplicate": f"Likely duplicate of {signals.duplicate_of}: {title}.",
            "performance": f"Performance problem: {title}.",
            "bug": f"Defect reported: {title}.",
            "unknown": f"Not enough information to classify: {title}.",
        }[t]

    @staticmethod
    def _uncertainty(t: str, signals: Signals) -> str:
        parts = ["Rules-based classification (signal and keyword driven, no language model)."]
        unknown = [f for f in signals.missing_fields if f in ("service", "symptoms", "scope")]
        if unknown:
            parts.append("Unknown: " + ", ".join(unknown) + ".")
        if t == "regression":
            parts.append("The link to the deploy is based on timing only.")
        if t == "duplicate":
            parts.append(f"Assumes the same root cause as {signals.duplicate_of}.")
        if signals.injection_suspected:
            parts.append("The report contains text that looks like prompt injection; it was ignored.")
        return " ".join(parts)

    @staticmethod
    def _missing_info(t: str, signals: Signals) -> list[str]:
        qs = [QUESTIONS[f] for f in signals.missing_fields if f in QUESTIONS]
        if t in TYPE_QUESTIONS:
            qs.append(TYPE_QUESTIONS[t])
        return qs

    # ---- plan
    @staticmethod
    def _plan(t: str, signals: Signals, evidence: list[Evidence]) -> list[LLMStep]:
        def ids(*kinds: str) -> list[str]:
            return [e.id for e in evidence if e.kind in kinds][:1]

        S = lambda step, tool, why, ev=None: LLMStep(step=step, tool=tool, rationale=why, evidence_ids=ev or [])
        runbook = ids("runbook")
        if t == "security_privacy":
            return [
                S("Preserve evidence: do not purge logs, caches or sessions, and keep this open at its current severity.", None,
                  "Security runbook: preserve evidence first.", runbook),
                S("Create a ticket marked security-sensitive.", "create_ticket", "Safe, reversible, and keeps a record."),
                S("Escalate to the security on-call for review.", "escalate_security",
                  "Possible exposure needs a security decision; a human must approve.", runbook),
                S("Determine scope: which customers and data, and for how long.", None, "Needed to size the impact."),
            ]
        if t == "data_loss":
            return [
                S("Do not re-run or reverse the migration without a verified backup.", None,
                  "Re-running could destroy more data.", runbook),
                S("Create a ticket for the data owner.", "create_ticket", "Safe, reversible, and keeps a record."),
                S("Page the service owner to confirm impact and stop further writes if safe.", "page_owner",
                  "Possible data loss needs an owner decision; a human must approve.", runbook),
                S("Confirm the most recent good backup and its restore point.", None, "Recovery depends on it."),
            ]
        if t == "outage":
            return [
                S("Confirm scope using the health of every service, not just the reported one.", None,
                  "Outage runbook: confirm scope first.", runbook),
                S("Create a ticket and link the reports.", "create_ticket", "Safe, reversible, and keeps a record."),
                S("Declare an incident and page the on-call owner.", "page_owner",
                  "Widespread impact needs a human incident commander; a human must approve.", runbook),
                S("Check shared infrastructure and the most recent deploys across services.", None,
                  "Common causes of multi-service failure."),
            ]
        if t == "regression":
            dep = ids("deployment")
            return [
                S("Compare the error rate with the deploy time to confirm the link.", None,
                  "Timing alone is not proof.", dep),
                S("Create a ticket.", "create_ticket", "Safe, reversible, and keeps a record."),
                S(f"Propose rolling back deploy {signals.correlated_deploy}; the owner must approve before anything changes.",
                  "propose_rollback", "Errors began shortly after this deploy.", dep + runbook),
                S("Notify the service owner.", "page_owner", "Owner decides on rollback; a human must approve.", runbook),
            ]
        if t == "duplicate":
            return [
                S(f"Add a comment to the original ticket for {signals.duplicate_of} instead of opening a new one.",
                  "add_ticket_comment", "Same service and problem fired recently.", ids("alert")),
                S("Do not page anyone unless user impact is confirmed.", None, "Avoid alert noise."),
            ]
        if t == "performance":
            return [
                S("Create a ticket.", "create_ticket", "Safe, reversible, and keeps a record."),
                S("Check recent changes and capacity for the affected service.", None, "Common causes.", runbook),
            ]
        if t == "bug":
            return [
                S("Create a ticket for the owning team.", "create_ticket", "Safe, reversible, and keeps a record."),
                S("Route to the team backlog; no paging needed unless impact grows.", None, "Limited impact."),
            ]
        return [  # unknown
            S("Ask the reporter for the missing information listed below.", None,
              "Too little information to classify safely."),
            S("Create a ticket marked 'needs more information' so the report is not lost.", "create_ticket",
              "Safe, reversible, and keeps a record."),
        ]

    @staticmethod
    def _cited(evidence: list[Evidence]) -> list[str]:
        """Cite only the best item of each kind (evidence is already ranked), not everything retrieved."""
        out = []
        for kind in ("deployment", "alert", "runbook", "past_incident", "health"):
            first = next((e.id for e in evidence if e.kind == kind), None)
            if first:
                out.append(first)
        return out

    # ---- entry point
    def triage(self, incident: Incident, signals: Signals, evidence: list[Evidence],
               feedback: Optional[str] = None) -> str:
        t = self.classify(incident, signals)
        low = signals.insufficient_info or t == "unknown" or signals.injection_suspected
        out = LLMTriage(
            incident_type=t,
            severity=self.severity(t, signals),
            confidence="low" if low else "medium",
            summary=self._summary(t, incident, signals),
            evidence_ids=self._cited(evidence),
            uncertainty=self._uncertainty(t, signals),
            missing_info=self._missing_info(t, signals),
            plan=self._plan(t, signals, evidence),
        )
        return out.model_dump_json()


# ============================================================ gemini triager
class GeminiTriager:
    source = "llm"

    def __init__(self, api_key: str, model: Optional[str] = None, client: Any = None,
                 sleep: Callable[[float], None] = time.sleep, max_attempts: int = 3, timeout_s: float = 30.0):
        self._api_key = api_key
        self.model = model or DEFAULT_GEMINI_MODEL
        self._sleep, self._max_attempts, self._timeout_s = sleep, max_attempts, timeout_s
        self._client = client if client is not None else self._build_client()

    @property
    def name(self) -> str:
        return f"gemini:{self.model}"

    def __repr__(self) -> str:  # never include the key
        return f"GeminiTriager(model={self.model!r})"

    def _build_client(self):
        from google import genai
        from google.genai import types
        return genai.Client(api_key=self._api_key,
                            http_options=types.HttpOptions(timeout=int(self._timeout_s * 1000)))

    def _config(self):
        from google.genai import types
        return types.GenerateContentConfig(
            system_instruction=SYSTEM_PROMPT, temperature=0,
            response_mime_type="application/json", response_schema=LLMTriage,
            max_output_tokens=4096)

    def _scrub(self, text: str) -> str:
        return text.replace(self._api_key, "***") if self._api_key else text

    def triage(self, incident: Incident, signals: Signals, evidence: list[Evidence],
               feedback: Optional[str] = None) -> str:
        prompt = build_user_prompt(incident, signals, evidence, feedback)
        config = self._config()
        for attempt in range(self._max_attempts):
            try:
                resp = self._client.models.generate_content(model=self.model, contents=prompt, config=config)
                text = getattr(resp, "text", None)
                if not text or not text.strip():
                    raise TriagerError("Gemini returned an empty response")
                return text
            except TriagerError:
                raise
            except Exception as e:
                code = getattr(e, "code", None)
                if code in RETRYABLE_CODES and attempt < self._max_attempts - 1:
                    self._sleep(2.0 * (2 ** attempt))      # 2s, 4s, ...
                    continue
                raise TriagerError(
                    f"Gemini call failed ({type(e).__name__}, code={code}): {self._scrub(str(e))[:300]}") from None
        raise TriagerError("Gemini call failed")  # pragma: no cover


# ============================================================ factory
def make_triager(mode: str = "auto", *, client: Any = None, load_dotenv_file: bool = True) -> Triager:
    """offline -> RulesTriager. auto -> Gemini if GEMINI_API_KEY is set (else Rules). live -> Gemini or error."""
    if mode not in ("auto", "offline", "live"):
        raise ValueError(f"unknown mode {mode!r}; use auto, offline or live")
    if mode == "offline":
        return RulesTriager()
    if load_dotenv_file:
        from dotenv import load_dotenv
        load_dotenv(ROOT / ".env", override=False)
    key = os.environ.get("GEMINI_API_KEY", "").strip()
    if not key:
        if mode == "live":
            raise MissingApiKey("GEMINI_API_KEY is not set. Add it to .env or use --offline.")
        return RulesTriager()
    model = os.environ.get("GEMINI_MODEL", "").strip() or None
    try:
        return GeminiTriager(key, model=model, client=client)
    except ImportError:
        if mode == "live":
            raise
        return RulesTriager()
