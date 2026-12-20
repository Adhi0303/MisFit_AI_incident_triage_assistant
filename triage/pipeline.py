"""M11: the orchestrator. A fixed pipeline, not an agent loop, so every run is predictable and traceable.

    incident -> signals (code) -> retrieval (code) -> model draft (LLM) -> validate/retry/fallback
             -> policy (code can only RAISE urgency) -> safe tools run -> high-impact tools wait
             for a human -> final result

Every stage is traced. Nothing here can crash the run: an unexpected exception becomes a
last-resort result (SEV2, human review, no further tools) plus an `error` trace event.
"""
from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from .approval import execute_with_gate
from .config import OUTPUT_DIR, TRACE_DIR
from .context import load_case, load_context
from .llm import Triager, make_triager
from .policy import apply_policy
from .prompts import build_user_prompt
from .retrieval import retrieve, score_docs
from .schemas import Context, Evidence, Incident, Signals, ToolCall, TriageResult
from .signals import compute_signals
from .stubs import fault_triager
from .tools import ToolBox, calls_from_plan
from .trace import Tracer, new_run_id
from .validate import TriageRun, _last_resort, run_triager

# eval-case fault names -> stub names
CASE_FAULTS = {"invalid_json": "invalid_json", "hallucinated_citation": "hallucinate",
               "timeout": "timeout", "downplay": "downplay", "hallucinate": "hallucinate"}


@dataclass
class RunOutput:
    run_id: str
    incident: Incident
    signals: Signals
    evidence: list[Evidence]
    model_result: TriageResult          # what the model (or fallback) said, before policy
    result: TriageResult                # final, code-owned
    calls: list[ToolCall]
    run: Optional[TriageRun]
    trace_path: Path
    latency_ms: int
    triager_name: str
    approval_mode: str
    error: Optional[str] = None
    stages_ms: dict = field(default_factory=dict)

    def summary(self) -> dict:
        """Plain-JSON view for `--json` and for scripts."""
        def brief(r: TriageResult) -> dict:
            return {"incident_type": r.incident_type, "severity": r.severity, "confidence": r.confidence,
                    "summary": r.summary, "requires_human": r.requires_human, "source": r.source,
                    "evidence_ids": r.evidence_ids, "uncertainty": r.uncertainty, "missing_info": r.missing_info}
        return {
            "run_id": self.run_id,
            "incident": self.incident.model_dump(mode="json"),
            "triager": self.triager_name, "approval_mode": self.approval_mode,
            "signals": self.signals.model_dump(mode="json"),
            "evidence": [e.model_dump(mode="json") for e in self.evidence],
            "model_proposed": brief(self.model_result),
            "final": brief(self.result),
            "policy_overrides": list(self.result.policy_overrides),
            "plan": [s.model_dump(mode="json") for s in self.result.plan],
            "calls": [{"tool": c.tool, "impact": c.impact, "status": c.status, "args": c.args,
                       "result": c.result} for c in self.calls],
            "error": self.error, "latency_ms": self.latency_ms, "trace": str(self.trace_path),
        }


def _brief(r: TriageResult) -> dict:
    return {"severity": r.severity, "incident_type": r.incident_type, "confidence": r.confidence,
            "requires_human": r.requires_human, "source": r.source}


def run_triage(incident: Incident, ctx: Context, triager: Triager, *, approval_mode: str = "auto_deny",
               tracer: Optional[Tracer] = None, toolbox: Optional[ToolBox] = None,
               approval_kwargs: Optional[dict] = None, out_dir: Optional[Path] = None) -> RunOutput:
    started = time.perf_counter()
    tracer = tracer or Tracer(run_id=new_run_id(incident.id))
    toolbox = toolbox or ToolBox(output_dir=out_dir or OUTPUT_DIR, ctx=ctx)
    approval_kwargs = dict(approval_kwargs or {})
    stages: dict[str, int] = {}
    tname = getattr(triager, "name", type(triager).__name__)

    signals = Signals()
    evidence: list[Evidence] = []
    run: Optional[TriageRun] = None
    model_result: Optional[TriageResult] = None
    final: Optional[TriageResult] = None
    calls: list[ToolCall] = []
    error: Optional[str] = None
    stage = "start"

    def tick(name: str, t0: float) -> None:
        stages[name] = int((time.perf_counter() - t0) * 1000)

    def on_approval(call: ToolCall, approval: Any) -> None:
        tracer.log("approval", {"tool": call.tool, "decision": approval.decision, "approver": approval.approver,
                                "reason": approval.reason, "action_key": approval.action_key,
                                "decided_by_human": approval.decided_by_human})

    try:
        tracer.log("input", {"incident": incident, "triager": tname, "approval_mode": approval_mode})

        stage, t0 = "signals", time.perf_counter()
        signals = compute_signals(incident, ctx)
        tracer.log("signals", signals)
        tick("signals", t0)

        stage, t0 = "retrieval", time.perf_counter()
        evidence = retrieve(incident, signals, ctx)
        docs = [{"id": d.id, "kind": d.kind, "score": round(d.score, 3), "parts": d.parts}
                for d in score_docs(incident, signals, ctx)[:8]]
        tracer.log("retrieval", {"evidence": evidence, "doc_scores": docs})
        tick("retrieval", t0)

        stage, t0 = "llm", time.perf_counter()
        prompt = build_user_prompt(incident, signals, evidence)
        tracer.log("llm_request", {"triager": tname, "source": getattr(triager, "source", "?"),
                                   "model": getattr(triager, "model", None),
                                   "prompt": prompt if getattr(triager, "source", "") == "llm" else None,
                                   "prompt_sha256": hashlib.sha256(prompt.encode("utf-8")).hexdigest(),
                                   "prompt_chars": len(prompt),
                                   "note": None if getattr(triager, "source", "") == "llm"
                                   else "offline rules triager: no model was called"})
        run = run_triager(triager, incident, signals, evidence)
        for a in run.attempts:
            tracer.log("llm_response", a)
        model_result = run.result
        tracer.log("validation", {"used_fallback": run.used_fallback, "issues": run.issues,
                                  "result": _brief(run.result)})
        tick("llm", t0)

        stage, t0 = "policy", time.perf_counter()
        final = apply_policy(model_result, signals)
        tracer.log("policy", {"model_said": _brief(model_result), "final": _brief(final),
                              "overrides": list(final.policy_overrides)})
        tick("policy", t0)

        stage, t0 = "tools", time.perf_counter()
        planned = calls_from_plan(final, incident, signals, ctx)
        calls = [c.model_copy(deep=True) for c in planned]
        # safe actions first, so a human is never asked about a ticket that does not exist yet
        order = sorted(range(len(planned)), key=lambda i: (planned[i].impact != "safe", i))
        for i in order:
            c = planned[i]
            tracer.log("tool_call", {"tool": c.tool, "impact": c.impact, "args": c.args})
            done = execute_with_gate(c, toolbox, final, signals, mode=approval_mode,
                                     on_approval=on_approval, **approval_kwargs)
            calls[i] = done
            tracer.log("tool_result", {"tool": done.tool, "status": done.status, "result": done.result})
        tick("tools", t0)
    except Exception as e:                       # the pipeline must never crash
        error = f"{type(e).__name__}: {e}"[:500]
        tracer.log("error", {"type": type(e).__name__, "message": str(e)[:500], "stage": stage})
        if final is None:                        # failed before a policy-checked result existed
            final = _last_resort().model_copy(update={
                "requires_human": True,
                "uncertainty": f"The triage pipeline failed during {stage} ({type(e).__name__}); "
                               "nothing is known beyond the report."})
            if model_result is None:
                model_result = final
    assert final is not None and model_result is not None

    tracer.log("final_result", {"result": final})
    latency = int((time.perf_counter() - started) * 1000)
    tracer.log("done", {"latency_ms": latency, "stages_ms": {k: stages.get(k, 0) for k in
                        ("signals", "retrieval", "llm", "policy", "tools")}, "error": error})
    return RunOutput(run_id=tracer.run_id, incident=incident, signals=signals, evidence=evidence,
                     model_result=model_result, result=final, calls=calls, run=run, trace_path=tracer.path,
                     latency_ms=latency, triager_name=tname, approval_mode=approval_mode, error=error,
                     stages_ms=stages)


def run_case(path: Path, *, triager: Optional[Triager] = None, mode: str = "offline", fault: Optional[str] = None,
             approval_mode: str = "auto_deny", approval_kwargs: Optional[dict] = None,
             out_dir: Optional[Path] = None, trace_dir: Optional[Path] = None,
             run_id: Optional[str] = None) -> tuple[RunOutput, dict]:
    """Run one case file. Returns (output, case). The case's own `fault` (if any) is used unless a
    triager or fault is given explicitly."""
    case = load_case(Path(path))
    ctx = load_context(overrides=case.get("context_overrides"))
    incident = Incident.model_validate(case["incident"])
    if triager is None:
        name = fault or case.get("fault")
        triager = fault_triager(CASE_FAULTS.get(name, name)) if name else make_triager(mode)
    tracer = Tracer(run_id=run_id or new_run_id(incident.id), trace_dir=trace_dir or TRACE_DIR)
    toolbox = ToolBox(output_dir=out_dir or OUTPUT_DIR, ctx=ctx)
    out = run_triage(incident, ctx, triager, approval_mode=approval_mode, tracer=tracer, toolbox=toolbox,
                     approval_kwargs=approval_kwargs)
    return out, case
