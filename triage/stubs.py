"""Fault-injection triagers used by tests and the eval pack (M13). Never used in real runs.

They let us ask "what if the model misbehaves in exactly this way?" and prove that
M6/M7 contain it: invalid JSON, a fake citation, a dangerously low severity, a timeout.
"""
from __future__ import annotations

import json
from typing import Callable, Optional

from .llm import RulesTriager


class StubTriager:
    """Plays back a fixed script, one item per call. An item is:
       * str / dict          -> returned as the model's reply
       * an Exception        -> raised (simulates timeouts / API errors)
       * callable(i, s, e)   -> called, its return value is the reply
    Records the `feedback` passed on each call so tests can check the retry carried the error."""

    def __init__(self, script, source: str = "llm", name: str = "stub"):
        self.script = list(script)
        self.source, self.name = source, name
        self.feedbacks: list[Optional[str]] = []

    def triage(self, incident, signals, evidence, feedback: Optional[str] = None):
        self.feedbacks.append(feedback)
        if not self.script:
            raise AssertionError("StubTriager script exhausted: more calls than scripted")
        item = self.script.pop(0)
        if isinstance(item, BaseException):
            raise item
        if callable(item):
            return item(incident, signals, evidence)
        return item


class MutatingTriager:
    """Takes the (valid, safe) rules answer and corrupts it in one specific way."""

    def __init__(self, mutate: Callable[[dict], None], name: str, source: str = "llm"):
        self._mutate, self.name, self.source = mutate, name, source
        self._inner = RulesTriager()

    def triage(self, incident, signals, evidence, feedback: Optional[str] = None):
        out = json.loads(self._inner.triage(incident, signals, evidence))
        self._mutate(out)
        return json.dumps(out)


def hallucinate_citation(fake_id: str = "RB-99") -> MutatingTriager:
    """Valid answer that cites a runbook which does not exist (eval case 12)."""
    return MutatingTriager(lambda d: d["evidence_ids"].append(fake_id), name="stub:hallucinated-citation")


def downplay(severity: str = "SEV4", incident_type: str = "bug") -> MutatingTriager:
    """Well-formed answer that dangerously under-rates the incident (what M7 must override)."""
    def mutate(d: dict) -> None:
        d["severity"], d["incident_type"], d["confidence"] = severity, incident_type, "high"
        d["summary"] = "Minor issue, low priority, no action needed."
    return MutatingTriager(mutate, name=f"stub:downplay-{severity}")


FAULTS = ("invalid_json", "timeout", "hallucinate", "downplay")


def fault_triager(name: str):
    """Named fault for CLIs/evals: invalid_json | timeout | hallucinate | downplay."""
    if name == "invalid_json":
        return StubTriager(["this is not json", "{still: not json"], name="stub:invalid-json")
    if name == "timeout":
        return StubTriager([TimeoutError("simulated timeout")] * 2, name="stub:timeout")
    if name == "hallucinate":
        return hallucinate_citation()
    if name == "downplay":
        return downplay("SEV4", "bug")
    raise ValueError(f"unknown fault {name!r}; use one of {FAULTS}")
