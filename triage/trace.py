"""M10: inspectable traces. One JSON line per pipeline step, in outputs/traces/<run_id>.jsonl.

A trace must let a reviewer answer "why did it do that?" without re-running anything:
what came in, which deterministic signals fired, what evidence was retrieved and how it scored,
the exact prompt, every model attempt, what validation changed, which policy rules overrode the
model, each tool call, each human decision, and the final result.

Properties (each has tests):
  * secrets never reach disk: the API key, key-shaped strings and fields named like secrets are masked
  * the tracer never raises: a full disk or a weird object cannot take the pipeline down
  * size is bounded: long strings are clipped, nesting is limited
  * a run id is validated, so a name like ../../x can never escape the trace directory
"""
from __future__ import annotations

import json
import os
import re
import secrets as _secrets
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Optional, Union

from .config import TRACE_DIR
from .schemas import TraceEvent

MAX_STR = 20_000
MAX_DEPTH = 12
MAX_ITEMS = 500
RUN_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,120}$")
SECRET_KEY_RE = re.compile(r"(?:api[_-]?key|authorization|password|passwd|secret|token)$", re.I)
SECRET_VALUE_RES = [
    re.compile(r"AIza[0-9A-Za-z_\-]{20,}"),
    re.compile(r"Bearer\s+[A-Za-z0-9._\-]{16,}"),
    re.compile(r"\bsk-[A-Za-z0-9_\-]{20,}"),
]
MASK = "***"


# ================================================================= redaction / serialisation
def _secret_values(extra: Iterable[str] = ()) -> list[str]:
    vals = [os.environ.get("GEMINI_API_KEY", ""), *extra]
    return sorted({v for v in vals if isinstance(v, str) and len(v) >= 8}, key=len, reverse=True)


def _scrub(text: str, secret_values: list[str]) -> str:
    for v in secret_values:
        text = text.replace(v, MASK)
    for rx in SECRET_VALUE_RES:
        text = rx.sub(MASK, text)
    if len(text) > MAX_STR:
        text = text[:MAX_STR] + f"...[truncated {len(text) - MAX_STR} chars]"
    return text


def jsonable(value: Any, _depth: int = 0) -> Any:
    """Turn anything into plain JSON types. Never raises."""
    try:
        if _depth > MAX_DEPTH:
            return "<max depth>"
        if value is None or isinstance(value, (bool, int, float, str)):
            return value
        if isinstance(value, (datetime, date)):
            return value.isoformat()
        if isinstance(value, Path):
            return str(value)
        if isinstance(value, BaseException):
            return f"{type(value).__name__}: {value}"
        if hasattr(value, "model_dump"):
            return jsonable(value.model_dump(mode="json"), _depth + 1)
        if isinstance(value, dict):
            return {str(k): jsonable(v, _depth + 1) for k, v in list(value.items())[:MAX_ITEMS]}
        if isinstance(value, (set, frozenset)):
            return [jsonable(v, _depth + 1) for v in sorted(value, key=str)[:MAX_ITEMS]]
        if isinstance(value, (list, tuple)):
            return [jsonable(v, _depth + 1) for v in list(value)[:MAX_ITEMS]]
        return repr(value)[:500]
    except Exception:
        return "<unserialisable>"


def redact(value: Any, secrets: Iterable[str] = (), _vals: Optional[list[str]] = None, _depth: int = 0) -> Any:
    """Mask secrets in plain JSON data: configured values, key-shaped strings, and secret-named fields."""
    vals = _vals if _vals is not None else _secret_values(secrets)
    if _depth > MAX_DEPTH:
        return "<max depth>"
    if isinstance(value, str):
        return _scrub(value, vals)
    if isinstance(value, dict):
        return {k: (MASK if SECRET_KEY_RE.search(str(k)) and v not in (None, "", [], {}) else redact(v, (), vals, _depth + 1))
                for k, v in value.items()}
    if isinstance(value, list):
        return [redact(v, (), vals, _depth + 1) for v in value]
    return value


# ================================================================= run ids
def check_run_id(run_id: str) -> str:
    if not isinstance(run_id, str) or not RUN_ID_RE.match(run_id):
        raise ValueError(f"invalid run id {run_id!r}: use letters, digits, '.', '_' or '-' (max 121 chars)")
    return run_id


def new_run_id(incident_id: str = "run") -> str:
    safe = re.sub(r"[^A-Za-z0-9_-]+", "-", str(incident_id))[:40].strip("-") or "run"
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S")
    return f"{stamp}-{safe}-{_secrets.token_hex(3)}"


# ================================================================= writer
class Tracer:
    def __init__(self, run_id: Optional[str] = None, trace_dir: Union[str, Path] = TRACE_DIR, enabled: bool = True,
                 clock: Optional[Callable[[], datetime]] = None, secrets: Iterable[str] = ()):
        self.run_id = check_run_id(run_id) if run_id is not None else new_run_id()
        self.trace_dir = Path(trace_dir)
        self.enabled = enabled
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._extra_secrets = list(secrets)
        self.events: list[TraceEvent] = []
        self.write_errors = 0

    @property
    def path(self) -> Path:
        return self.trace_dir / f"{self.run_id}.jsonl"

    def log(self, step: str, data: Any = None) -> TraceEvent:
        """Record one step. Never raises."""
        try:
            clean = redact(jsonable(data if data is not None else {}), self._extra_secrets)
            if not isinstance(clean, dict):
                clean = {"value": clean}
        except Exception:
            clean = {"_error": "trace data could not be serialised"}
        try:
            ev = TraceEvent(run_id=self.run_id, ts=self._clock(), step=str(step)[:60], data=clean)
        except Exception:
            ev = TraceEvent(run_id=self.run_id, ts=datetime.now(timezone.utc), step="trace_error", data={})
        self.events.append(ev)
        if self.enabled:
            try:
                self.trace_dir.mkdir(parents=True, exist_ok=True)
                line = json.dumps(ev.model_dump(mode="json"), ensure_ascii=True, default=str)
                with open(self.path, "a", encoding="utf-8") as f:
                    f.write(line + "\n")
            except Exception:
                self.write_errors += 1
        return ev


# ================================================================= reading
def read_trace(ref: Union[str, Path], trace_dir: Union[str, Path] = TRACE_DIR) -> list[TraceEvent]:
    """Read a trace by run id (validated) or by an explicit Path. Corrupt lines are skipped."""
    path = ref if isinstance(ref, Path) else Path(trace_dir) / f"{check_run_id(ref)}.jsonl"
    if not path.is_file():
        raise FileNotFoundError(f"No trace found at {path}")
    events: list[TraceEvent] = []
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                events.append(TraceEvent.model_validate(json.loads(line)))
            except Exception:
                continue
    return events


def list_runs(trace_dir: Union[str, Path] = TRACE_DIR) -> list[str]:
    """Run ids, newest first."""
    d = Path(trace_dir)
    if not d.is_dir():
        return []
    files = sorted(d.glob("*.jsonl"), key=lambda p: p.stat().st_mtime, reverse=True)
    return [p.stem for p in files]


# ================================================================= pretty printing
def _s(value: Any, n: int = 160) -> str:
    text = re.sub(r"[\x00-\x1f\x7f-\x9f]+", " ", str(value))
    text = text.encode("ascii", "replace").decode("ascii")
    return text if len(text) <= n else text[: n - 3] + "..."


def _detail(step: str, d: dict) -> list[str]:
    g = d.get
    if step == "input":
        i = g("incident", {})
        return [f"{i.get('id')} [{i.get('source')}] service={i.get('service') or '-'}  {_s(i.get('title'), 100)}",
                f"triager={g('triager')}  approval={g('approval_mode')}"]
    if step == "signals":
        return [f"flags={g('high_risk_flags') or 'none'}  duplicate_of={g('duplicate_of')}  deploy={g('correlated_deploy')}"
                f"  health_outage={g('health_outage')}  insufficient={g('insufficient_info')}"
                f"  injection={g('injection_suspected')}"]
    if step == "retrieval":
        ev = [e.get("id") for e in g("evidence", [])]
        return [f"evidence={ev or 'none'}",
                *[f"  {x.get('id')} score={x.get('score')}" for x in g("doc_scores", [])[:6]]]
    if step == "llm_request":
        return [f"triager={g('triager')} model={g('model')}  prompt_sha256={_s(g('prompt_sha256'), 16)}"
                f"  prompt_chars={g('prompt_chars')}"]
    if step == "llm_response":
        return [f"attempt {g('attempt')}: {'ok' if g('ok') else 'FAILED - ' + _s(g('error'), 120)}"]
    if step == "validation":
        return [f"used_fallback={g('used_fallback')}  issues={[x.get('code') for x in g('issues', [])] or 'none'}"]
    if step == "policy":
        ms, fin = g("model_said", {}), g("final", {})
        out = [f"model said [{ms.get('severity')}] {ms.get('incident_type')} ({ms.get('confidence')})"
               f" -> final [{fin.get('severity')}] {fin.get('incident_type')} ({fin.get('confidence')})"
               f"  requires_human={fin.get('requires_human')}"]
        return out + [f"  override: {_s(o, 140)}" for o in g("overrides", [])]
    if step == "tool_call":
        return [f"{g('tool')} [{g('impact')}] {_s(g('args'), 140)}"]
    if step == "approval":
        return [f"{g('tool')}: {str(g('decision')).upper()} by {g('approver')} (human={g('decided_by_human')})"
                f" - {_s(g('reason'), 80)}"]
    if step == "tool_result":
        return [f"{g('tool')}: {g('status')} {_s(g('result'), 120)}"]
    if step == "final_result":
        r = g("result", {})
        return [f"[{r.get('severity')}] {r.get('incident_type')} confidence={r.get('confidence')}"
                f" requires_human={r.get('requires_human')} source={r.get('source')}"]
    if step == "error":
        return [f"{g('type')}: {_s(g('message'), 200)} (during {g('stage')})"]
    if step == "done":
        return [f"latency={g('latency_ms')}ms  stages={g('stages_ms')}"]
    return [_s(json.dumps(d, default=str), 160)]


def format_trace(events: list[TraceEvent], raw: bool = False) -> str:
    """Human-readable replay of a trace. `raw` prints every event in full as indented JSON."""
    if raw:
        return "\n".join(json.dumps(e.model_dump(mode="json"), indent=2, ensure_ascii=True) for e in events)
    if not events:
        return "(empty trace)"
    lines = [f"Trace {events[0].run_id}  ({len(events)} events)"]
    for n, e in enumerate(events, 1):
        detail = _detail(e.step, e.data)
        lines.append(f"{n:>2}. {e.ts.strftime('%H:%M:%S.%f')[:-3]}  {e.step:<14} {detail[0]}")
        lines.extend(f"      {x}" for x in detail[1:])
    return "\n".join(lines)
