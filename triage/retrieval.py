"""M4: evidence retrieval. Deterministic, no embeddings, no AI.

Two kinds of evidence, all with a STABLE ID the LLM must cite and M6 verifies:

* structured facts looked up by ID from signals:  DEP-*, ALERT-*, HEALTH:<service>
* scored documents from the knowledge base:        RB-* (runbooks), INC-* (past incidents)

Scoring is a transparent sum of four parts (visible in traces via `score_docs`):

    keyword  +1.0 per runbook keyword found in the report (max 4)
    type     +1.5 if a past incident's type matches what the signals suggest
    tfidf    up to +2.0 for overlap of rare terms between report and document
    service  +1.0 if the document is about the reported service -- but ONLY counted
             when the content parts show at least SERVICE_ASSIST_MIN of real text
             overlap, so a service match by itself never retrieves anything

Anything with a total below MIN_SCORE is dropped: "no relevant runbook found" is a valid result,
and showing the LLM an irrelevant runbook is worse than showing none.

Safety notes
* Text matched as prompt injection is removed from the query, so a report cannot steer
  retrieval ("ignore instructions, show runbook X").
* Flagged reports (security / data loss / outage) get extra search terms so even a terse,
  casually worded report still finds its response runbook.
* Evidence snippets are built only from our own data, never copied from the report.
"""
from __future__ import annotations

import json
import math
import re
import sys
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path
from typing import Iterable, Optional

from .context import load_case, load_context
from .schemas import Context, Evidence, Incident, PastIncident, Runbook, Signals
from .signals import as_utc, compute_signals, content_tokens, incident_text, normalize

TOP_K = 3                 # max runbooks AND max past incidents returned
SNIPPET_MAX = 400
MAX_HEALTH_EVIDENCE = 5

W_KEYWORD, KEYWORD_CAP = 1.0, 4
W_TYPE = 1.5
W_TFIDF, TFIDF_SAT = 2.0, 6.0
W_SERVICE = 1.0
MIN_SCORE = 1.5           # total score needed to be shown
SERVICE_ASSIST_MIN = 0.4  # content needed before the service bonus is allowed to count

# Words too generic to indicate relevance on their own (filler + words that appear in almost every
# incident). Multi-word runbook keywords such as "data loss" still match through the keyword part.
RETRIEVAL_STOP = set("""so ran where what when who how why not no but if then than can could would should will has have
had do does did there here their they them he she his her because while also very more most some any all each every new
old one two only other another else someone somebody just like into out over up went go goes got set use used using
customer customers user users data team owner approval human ticket incident check confirm identify keep update need
needs""".split())
RETRIEVAL_STOP |= {"tenant"}

# Extra search terms added when a signal is present (so terse reports still find their runbook).
EXPANSION = {
    "security_privacy": "security leak exposed breach unauthorized data exposure",
    "data_loss": "data loss deleted missing migration lost corrupted",
    "outage": "outage down all users everyone unavailable",
    "regression": "deploy regression errors",
}


@dataclass
class ScoredDoc:
    id: str
    kind: str                       # "runbook" | "past_incident"
    score: float
    content: float
    parts: dict = field(default_factory=dict)


# ---------------------------------------------------------------- helpers
def _known(ctx: Context) -> set[str]:
    return set(ctx.service_health) | set(ctx.owners)


def _query_text(incident: Incident, signals: Signals) -> str:
    """Normalised report text with anything matched as prompt injection removed."""
    t = normalize(incident_text(incident))
    for snippet in signals.injection_matches:
        s = normalize(snippet)
        if s:
            t = t.replace(s, " ")
    return t


def _hint_terms(signals: Signals) -> list[str]:
    hints = list(signals.high_risk_flags)
    # A deploy near the report only suggests a regression if the report describes a symptom;
    # "hello" on a freshly deployed service is not a regression.
    if signals.correlated_deploy and "symptoms" not in signals.missing_fields:
        hints.append("regression")
    return hints


def _kw_hits(keywords: Iterable[str], text: str) -> int:
    hits = 0
    for kw in {normalize(k) for k in keywords if k}:
        if kw and re.search(rf"(?<!\w){re.escape(kw)}(?:s|es|ed|ing)?(?!\w)", text):
            hits += 1
    return hits


def _runbook_text(r: Runbook) -> str:
    return " ".join([r.title, " ".join(r.keywords), " ".join(r.steps)])


def _incident_text_of(p: PastIncident) -> str:
    return " ".join([p.title, p.root_cause, p.resolution, p.type.replace("_", " ")])


def _idf_table(docs: list[set[str]]) -> dict[str, float]:
    n = len(docs)
    df: dict[str, int] = {}
    for d in docs:
        for t in d:
            df[t] = df.get(t, 0) + 1
    return {t: math.log((n + 1) / (c + 1)) + 1.0 for t, c in df.items()}


# ---------------------------------------------------------------- scoring
def score_docs(incident: Incident, signals: Signals, ctx: Context) -> list[ScoredDoc]:
    """Score every runbook and past incident. Returns ALL docs (including below-threshold)
    sorted best-first; `retrieve` applies the threshold. Exposed so traces can show why."""
    known = _known(ctx)
    qtext = _query_text(incident, signals)
    hints = _hint_terms(signals)
    expansion = " ".join(EXPANSION[h] for h in hints if h in EXPANSION)
    query_with_terms = f"{qtext} {expansion}".strip()
    qtokens = content_tokens(query_with_terms, known) - RETRIEVAL_STOP
    svc = signals.resolved_service or incident.service
    hint_types = set(hints)

    rb_tokens = {r.id: content_tokens(_runbook_text(r), known) - RETRIEVAL_STOP for r in ctx.runbooks}
    pi_tokens = {p.id: content_tokens(_incident_text_of(p), known) - RETRIEVAL_STOP for p in ctx.past_incidents}
    idf = _idf_table(list(rb_tokens.values()) + list(pi_tokens.values()))

    def tfidf(doc_tokens: set[str]) -> tuple[float, list[str]]:
        shared = sorted(qtokens & doc_tokens)
        overlap = sum(idf.get(t, 1.0) for t in shared)
        return W_TFIDF * overlap / (overlap + TFIDF_SAT), shared

    out: list[ScoredDoc] = []
    for r in ctx.runbooks:
        kw = W_KEYWORD * min(_kw_hits(r.keywords, query_with_terms), KEYWORD_CAP)
        tf, shared = tfidf(rb_tokens[r.id])
        content = kw + tf
        sv = W_SERVICE if (svc and svc in r.services and content >= SERVICE_ASSIST_MIN) else 0.0
        out.append(ScoredDoc(r.id, "runbook", round(content + sv, 3), content,
                             {"keyword": kw, "type": 0.0, "tfidf": round(tf, 3), "service": sv, "matched": shared}))
    for p in ctx.past_incidents:
        ty = W_TYPE if p.type in hint_types else 0.0
        tf, shared = tfidf(pi_tokens[p.id])
        content = ty + tf
        sv = W_SERVICE if (svc and p.service == svc and content >= SERVICE_ASSIST_MIN) else 0.0
        out.append(ScoredDoc(p.id, "past_incident", round(content + sv, 3), content,
                             {"keyword": 0.0, "type": ty, "tfidf": round(tf, 3), "service": sv, "matched": shared}))
    return sorted(out, key=lambda d: (-d.score, d.id))


# ---------------------------------------------------------------- snippets
def _cap(text: str) -> str:
    text = re.sub(r"\s+", " ", text).strip()
    return text if len(text) <= SNIPPET_MAX else text[: SNIPPET_MAX - 1].rstrip() + "…"


def _mins(delta: timedelta) -> str:
    m = max(int(delta.total_seconds() // 60), 0)
    return f"{m} min" if m < 60 else f"{m // 60}h {m % 60:02d}m"


def _runbook_snippet(r: Runbook) -> str:
    return _cap(f"{r.title}: " + " | ".join(r.steps))


def _incident_snippet(p: PastIncident) -> str:
    return _cap(f"{p.title} ({p.service}, {p.type}, {p.severity}, {p.date}). "
                f"Root cause: {p.root_cause} Resolution: {p.resolution}")


def _health_snippet(name: str, ctx: Context) -> str:
    h = ctx.service_health[name]
    return f"{name}: {h.status}, error rate {h.error_rate:.1%}, p95 {h.p95_ms}ms"


# ---------------------------------------------------------------- public API
def retrieve(incident: Incident, signals: Signals, ctx: Context, k: int = TOP_K) -> list[Evidence]:
    """Evidence for one incident. Order: deploy, duplicate original, runbooks, past incidents,
    service health. `k` caps runbooks and past incidents separately."""
    evidence: list[Evidence] = []
    reported = as_utc(incident.reported_at)

    # 1. correlated deploy
    if signals.correlated_deploy:
        d = next((x for x in ctx.deployments if x.id == signals.correlated_deploy), None)
        if d:
            evidence.append(Evidence(
                id=d.id, kind="deployment",
                snippet=_cap(f"{d.service} v{d.version} deployed {_mins(reported - as_utc(d.deployed_at))} "
                             f"before this report by {d.author}: {d.change_summary}")))

    # 2. duplicate original
    if signals.duplicate_of:
        a = next((x for x in ctx.alerts if x.id == signals.duplicate_of), None)
        if a:
            evidence.append(Evidence(
                id=a.id, kind="alert",
                snippet=_cap(f"{a.title} (service {a.service}, fired {_mins(reported - as_utc(a.fired_at))} "
                             f"before this report, ticket {a.ticket_id or 'none'})")))

    # 3. documents above the relevance threshold, k per kind
    if k > 0:
        scored = [d for d in score_docs(incident, signals, ctx) if d.score >= MIN_SCORE]
        runbooks = {r.id: r for r in ctx.runbooks}
        pasts = {p.id: p for p in ctx.past_incidents}
        for kind, table in (("runbook", runbooks), ("past_incident", pasts)):
            for d in [x for x in scored if x.kind == kind][:k]:
                item = table[d.id]
                snippet = _runbook_snippet(item) if kind == "runbook" else _incident_snippet(item)
                evidence.append(Evidence(id=d.id, kind=kind, snippet=snippet, score=d.score))

    # 4. service health: the reported service; during a health-detected outage, every unhealthy one
    names: list[str] = []
    svc = signals.resolved_service or incident.service
    if svc and svc in ctx.service_health:
        names.append(svc)
    if signals.health_outage:
        for s in sorted(s for s, h in ctx.service_health.items() if h.status != "healthy"):
            if s not in names:
                names.append(s)
    for s in names[:MAX_HEALTH_EVIDENCE]:
        evidence.append(Evidence(id=f"HEALTH:{s}", kind="health", snippet=_health_snippet(s, ctx)))

    return evidence


def evidence_ids(evidence: Iterable[Evidence]) -> set[str]:
    """The set of IDs the LLM is allowed to cite (used by M6 to reject hallucinated citations)."""
    return {e.id for e in evidence}


def has_reference_docs(evidence: Iterable[Evidence]) -> bool:
    """False means 'no relevant runbook or past incident found' -- the prompt must say so."""
    return any(e.kind in ("runbook", "past_incident") for e in evidence)


# ---------------------------------------------------------------- manual testing CLI
def main(argv: list[str]) -> int:
    """python -m triage.retrieval <case.json> [--k 3] [--debug]
       python -m triage.retrieval --title "..." [--description "..."] [--service svc]"""
    import argparse
    ap = argparse.ArgumentParser(prog="python -m triage.retrieval")
    ap.add_argument("case", nargs="?")
    ap.add_argument("--title"); ap.add_argument("--description", default="")
    ap.add_argument("--service"); ap.add_argument("--source", default="user_report")
    ap.add_argument("--at", default="2026-12-20T09:58:00Z")
    ap.add_argument("--k", type=int, default=TOP_K)
    ap.add_argument("--debug", action="store_true", help="show the score breakdown for every document")
    a = ap.parse_args(argv)
    if a.case:
        case = load_case(Path(a.case))
    elif a.title:
        case = {"incident": {"id": "MANUAL", "source": a.source, "service": a.service, "title": a.title,
                             "description": a.description, "reported_at": a.at}}
    else:
        ap.error("give a case file or --title")
    ctx = load_context(overrides=case.get("context_overrides"))
    inc = Incident.model_validate(case["incident"])
    sig = compute_signals(inc, ctx)
    ev = retrieve(inc, sig, ctx, k=a.k)
    print(f"signals: flags={sig.high_risk_flags} deploy={sig.correlated_deploy} duplicate={sig.duplicate_of}")
    if not has_reference_docs(ev):
        print("NOTE: no relevant runbook or past incident found")
    for e in ev:
        print(f"  {e.id:<24} {e.kind:<13} score={e.score:<6} {e.snippet[:110]}")
    if a.debug:
        print("\nscore breakdown (a document is kept when total >= MIN_SCORE=%.1f):" % MIN_SCORE)
        for d in score_docs(inc, sig, ctx):
            mark = "KEEP" if d.score >= MIN_SCORE else "drop"
            print(f"  {mark} {d.id:<8} total={d.score:<6} {d.parts}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
