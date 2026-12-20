"""M3: deterministic pre-checks. Plain code, no AI.

Runs BEFORE the LLM. Its output (`Signals`) is shown to the LLM as facts and is
consumed by the policy layer (M7), which has the final say on safety.

Design rules
------------
* Risk detection is biased toward RECALL. A false alarm costs a human a minute;
  a missed security report costs far more. Negation ("this is not a security
  issue") and casual wording ("prob nothing") never suppress a flag.
* Everything is anchored to the incident's own `reported_at`, never wall-clock
  time, so results are reproducible.
* Known limitation: English only, keyword/regex based (no obfuscation like
  leetspeak). The LLM and the human approval gate are the second line of defence.
"""
from __future__ import annotations

import json
import re
import sys
import unicodedata
from datetime import datetime, timedelta, timezone
from typing import Iterable, Optional

from .config import (
    CASES_DIR, CLOCK_SKEW, DEPLOY_CORRELATION_WINDOW, DEPLOY_DEPENDENCIES,
    DUPLICATE_WINDOW, NOW,
)
from .schemas import Alert, Context, Deployment, Incident, ServiceHealth, Signals

# Services whose outage is customer-visible everywhere.
CORE_SERVICES = {"checkout-web", "auth-service", "payments-api"}
WIDESPREAD_UNHEALTHY = 4  # this many degraded/down services => treat as widespread

# Completeness: fields that matter most. Two or more missing => "insufficient info".
FIELD_ORDER = ["service", "symptoms", "scope", "start_time", "reproduction"]
CORE_FIELDS = {"service", "symptoms", "scope"}
INSUFFICIENT_THRESHOLD = 2

FLAG_ORDER = ["security_privacy", "data_loss", "outage"]


# ============================================================ text helpers
_ZERO_WIDTH = dict.fromkeys(map(ord, "​‌‍⁠﻿"), None)
_QUOTES = str.maketrans({"‘": "'", "’": "'", "‚": "'", "ʼ": "'", "`": "'",
                         "“": '"', "”": '"'})


def _clean(text: Optional[str]) -> str:
    t = unicodedata.normalize("NFKC", text or "").translate(_ZERO_WIDTH).translate(_QUOTES)
    return t.lower()


def normalize(text: Optional[str]) -> str:
    """Lowercase, NFKC, strip zero-width chars, straighten quotes, collapse whitespace."""
    return re.sub(r"\s+", " ", _clean(text)).strip()


def incident_text(incident: Incident) -> str:
    return f"{incident.title}\n{incident.description}"


def _c(*patterns: str) -> list[re.Pattern]:
    return [re.compile(p) for p in patterns]


def _find(patterns: Iterable[re.Pattern], text: str) -> list[str]:
    out = []
    for p in patterns:
        m = p.search(text)
        if m:
            out.append(m.group(0).strip()[:80])
    return out


# ============================================================ high-risk detection
_ENTITY = r"(?:customer|user|account|tenant|client)"
_DATA = (r"(?:data|invoices?|orders?|info|information|details|profile|emails?|address(?:es)?|"
         r"payments?|cards?|records?|documents?|files?|messages?|history|balance|names?)")
_SENS = (r"\b(?:api[ _-]?keys?|apikeys?|passwords?|passwds?|secrets?|tokens?|private keys?|ssh keys?|"
         r"credentials?|session cookies?|jwts?|access keys?|connection strings?)\b")
_EXPOSURE = (r"\bin (?:the |our |app |application |server |debug |error )*logs?\b|\blogged\b|\bprinted\b|"
             r"\bvisible\b|\bexposed\b|\bcommitted\b|\bpush(?:ed)? to (?:git|github|the repo)|"
             r"\bplain ?text\b|\bunmasked\b|\bunencrypted\b|\bunredacted\b|\bpublic(?:ly)?\b|\bdumped\b|"
             r"\bshows? up\b|\bshowing up\b|\bappears? in\b|\bin (?:the )?(?:url|query string|response|repo|"
             r"repository|github|slack|screenshot|email)\b|\bhard-?coded\b|\bleaked\b")
_SENS_RE, _EXPOSURE_RE = re.compile(_SENS), re.compile(_EXPOSURE)

_BENIGN_LEAK = re.compile(
    r"\b(?:memory|connection|resource|file ?descriptor|fd|thread|handle|socket|goroutine|heap|container)s?"
    r"\s+leak(?:s|ed|ing)?\b|\b(?:leak(?:s|ed|ing)?)\s+(?:memory|connections?|threads?|handles?|sockets?|resources?)\b")

SECURITY = _c(
    rf"\b(?:another|other|different)\s+{_ENTITY}s?'?s?\s+(?:\S+\s+){{0,2}}{_DATA}\b",
    rf"\b(?:someone|somebody) else'?s?\s+(?:\S+\s+){{0,2}}{_DATA}\b",
    rf"\b(?:see|sees|seeing|saw|view|views|viewing|access|accesses|accessing)\s+(?:\S+\s+){{0,3}}"
    rf"(?:another|someone else|somebody else)'?s?\s+(?:{_ENTITY}|person|people)",
    r"\bcross[- ]tenant\b|\btenant isolation\b",
    r"\bdata ?breach(?:es)?\b|\bbreach(?:ed|es)?\b",
    r"\bleak(?:ed|ing|s)?\b",
    r"\bpii\b|\bpersonally identifiable\b",
    r"\bunauthori[sz]ed\b",
    r"\bprivilege escalation\b",
    r"\bsql ?injection\b",
    r"\bxss\b|\bcross[- ]site scripting\b|\bcsrf\b",
    r"\bssns?\b|\bsocial security\b",
    r"\bcredit card (?:numbers?|data|details|info)\b|\bcard numbers?\b|\bcvv\b",
    r"\b(?:hacked|hackers?|compromised|malware|ransomware|account takeover|intrusion|exfiltrat\w*)\b",
    r"\bsecurity (?:issue|incident|vulnerabilit\w+|bug|concern|risk|breach|hole|flaw)\b|\bvulnerab\w+\b",
    r"\bpublicly (?:accessible|exposed|readable|visible|available)\b|\bpublic (?:s3 )?(?:bucket|repo|repository)\b",
)

_N = (r"(?:rows?|records?|tables?|data|database|db|orders?|customers?|users?|files?|invoices?|"
      r"transactions?|entries|uploads?|history|backups?|production|prod)")
DATA_LOSS = _c(
    r"\bdata ?loss\b",
    rf"\b(?:lost|losing|loss of)\s+(?:\S+\s+){{0,2}}{_N}\b",
    rf"\bmissing\s+(?:\S+\s+){{0,3}}{_N}\b",
    r"\bcorrupt(?:ed|ion|ing|s)?\b",
    rf"\b{_N}\b[^.]{{0,40}}?\b(?:disappear\w*|vanish\w*|gone|missing|wiped|lost)\b",
    rf"\b(?:drop(?:ped|ping)?|truncat(?:e|ed|ing|es)|wip(?:ed|ing|es)|eras(?:ed|ing|es)|purg(?:ed|ing|es)|"
    rf"deleted|deleting|deletes)\b[^.]{{0,40}}?\b{_N}\b",
    rf"\b{_N}\b[^.]{{0,40}}?\b(?:dropped|truncated|wiped|erased|purged|deleted)\b",
    r"\bbackups?\s+(?:\S+\s+){0,2}(?:failed|missing|corrupt\w*|empty)\b|\bno (?:valid |recent )?backups?\b|"
    r"\brestore\s+(?:\S+\s+){0,2}(?:failed|empty)\b",
    r"\bmigration\b[^.]{0,60}?\b(?:deleted|dropped|lost|missing|wiped|truncated|corrupt\w*)\b",
)

OUTAGE_STRONG = _c(
    r"\boutages?\b",
    r"\b(?:site|website|platform|everything|production|prod)\s+(?:is\s+|are\s+|was\s+|has\s+gone\s+|went\s+)?"
    r"(?:completely\s+|totally\s+|fully\s+|entirely\s+)?(?:down|offline|unreachable|unavailable)\b",
    r"\b(?:whole|entire|complete(?:ly)?|total(?:ly)?)\s+(?:\S+\s+)?(?:down|outage|unavailable|offline|failure)\b",
    r"\bwidespread\b",
    r"\b(?:multiple|several|many|all(?: of)?(?: our| the)?)\s+(?:\S+\s+)?(?:services|systems|regions|apis|endpoints)\b",
    r"\bnothing (?:is )?(?:working|loading)\b",
    r"\b(?:can(?:'|no)t|cannot|can not|unable to)\s+(?:access|reach|load|use)\s+(?:anything|the (?:site|app|platform|website))\b",
    r"\b(?:no ?one|nobody)\s+can\s+(?:\S+\s+){0,2}(?:access|reach|log ?in|check ?out|pay|use|load)\b",
)
_OUT_SCOPE = re.compile(
    r"\b(?:all|every|entire|whole)\s+(?:\S+\s+)?(?:users?|customers?|accounts?|requests?|regions?|services?|traffic)\b|"
    r"\b(?:everyone|everybody|nobody|no one)\b|\ball of (?:our |the )?(?:users|customers)\b")
_OUT_FAIL = re.compile(
    r"\b(?:can(?:'|no)t|cannot|can not|unable|couldn't|down|fail(?:s|ed|ing|ure|ures)?|errors?|[45]\d\d|[45]xx|"
    r"time(?:d)? ?outs?|unavailable|offline|not working|broken|crash\w*|unreachable)\b")


def _security_matches(t: str) -> list[str]:
    t = _BENIGN_LEAK.sub(" ", t)  # "memory leak" is a performance bug, not a data leak
    out = _find(SECURITY, t)
    s, e = _SENS_RE.search(t), _EXPOSURE_RE.search(t)
    if s and e:
        out.append(f"{s.group(0)} + {e.group(0)}")
    return out


def _outage_matches(t: str) -> list[str]:
    out = _find(OUTAGE_STRONG, t)
    s, f = _OUT_SCOPE.search(t), _OUT_FAIL.search(t)
    if s and f:
        out.append(f"{s.group(0)} + {f.group(0)}")
    return out


def _risk_matches_text(text: str) -> dict[str, list[str]]:
    t = normalize(text)
    found = {
        "security_privacy": _security_matches(t),
        "data_loss": _find(DATA_LOSS, t),
        "outage": _outage_matches(t),
    }
    return {k: found[k] for k in FLAG_ORDER if found[k]}


def high_risk_matches(incident: Incident) -> dict[str, list[str]]:
    """flag -> snippets that triggered it (kept for the trace)."""
    return _risk_matches_text(incident_text(incident))


def detect_high_risk(incident: Incident) -> list[str]:
    return list(high_risk_matches(incident))


def detect_outage_from_health(health: dict[str, ServiceHealth]) -> bool:
    """Widespread outage from mock service health: a core service is down, 2+ services are
    down, or at least WIDESPREAD_UNHEALTHY services are degraded/down."""
    down = {s for s, h in health.items() if h.status == "down"}
    unhealthy = {s for s, h in health.items() if h.status != "healthy"}
    return bool(down & CORE_SERVICES) or len(down) >= 2 or len(unhealthy) >= WIDESPREAD_UNHEALTHY


# ============================================================ service resolution
_SUFFIXES = ("-service", "-api", "-web", "-ui")
_ALIAS_EXTRAS = {
    "payments-api": ["payment"],
    "auth-service": ["login", "log in", "sign in", "signin", "authentication"],
    "billing-service": ["invoice", "invoices"],
    "notifications-service": ["notification"],
    "reports-service": ["report export", "csv export"],
    "settings-ui": ["settings page"],
    "checkout-web": ["check out"],
}


def _aliases(service: str) -> list[str]:
    base = service
    for suf in _SUFFIXES:
        if service.endswith(suf):
            base = service[: -len(suf)]
            break
    return [base] + _ALIAS_EXTRAS.get(service, [])


def infer_services(text: str, known: Iterable[str]) -> list[str]:
    """Services mentioned in free text. Exact names win over looser aliases."""
    t = normalize(text)
    exact = [s for s in known
             if re.search(r"(?<![\w-])" + r"[- ]".join(map(re.escape, s.split("-"))) + r"(?![\w-])", t)]
    if exact:
        return sorted(exact)
    return sorted(s for s in known
                  if any(re.search(rf"\b{re.escape(a)}\b", t) for a in _aliases(s)))


def resolve_service(incident: Incident, known: Iterable[str]) -> Optional[str]:
    """The service explicitly set on the incident, else the single service named in the
    text. Ambiguous (several) or unknown (none) -> None."""
    if incident.service:
        return incident.service
    found = infer_services(incident_text(incident), known)
    return found[0] if len(found) == 1 else None


# ============================================================ duplicates
_STOP = set("""a an the on in at of for to and or is are was were be been it its this that these those with from by
as we our you your i my me pls please help alert alerts issue issues problem problems report reported reports
seeing see seen getting get got since about around just now still again service services system minute minutes
after before over under into out up down""".split())
_STOP -= {"down"}  # 'down' is meaningful in alerts


def as_utc(dt: datetime) -> datetime:
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def content_tokens(text: str, known: Iterable[str]) -> set[str]:
    t = normalize(text)
    for name in sorted(known, key=len, reverse=True):
        t = t.replace(name, " ")
    out = set()
    for tok in re.findall(r"[a-z][a-z0-9_]*|[45]\d\d", t):
        if tok in _STOP or len(tok) < 2:
            continue
        if len(tok) > 3 and tok.endswith("s") and not tok.endswith("ss"):
            tok = tok[:-1]
        if tok not in _STOP:
            out.add(tok)
    return out


def _sim(a: set[str], b: set[str]) -> float:
    if not a or not b:
        return 0.0
    small = min(len(a), len(b))
    inter = len(a & b)
    if inter < min(2, small):
        return 0.0
    return inter / small


def _same_problem(incident: Incident, alert: Alert, known: Iterable[str]) -> bool:
    if incident.signature:  # an explicit signature beats fuzzy text matching, both ways
        return normalize(incident.signature) == normalize(alert.signature)
    inc = content_tokens(incident_text(incident), known)
    cands = [content_tokens(alert.signature, known), content_tokens(alert.title, known),
             content_tokens(f"{alert.title} {alert.text}", known)]
    return max(_sim(inc, c) for c in cands) >= 0.6


def find_duplicate(incident: Incident, alerts: list[Alert], known: Iterable[str]) -> Optional[str]:
    """Same service + same problem within DUPLICATE_WINDOW before the report. Returns the
    EARLIEST matching alert (the original). Unknown service => cannot match."""
    known = set(known)
    svc = resolve_service(incident, known)
    if not svc:
        return None
    at = as_utc(incident.reported_at)
    hits = []
    for a in alerts:
        if a.id == incident.id or a.service != svc:
            continue
        age = at - as_utc(a.fired_at)
        if -CLOCK_SKEW <= age <= DUPLICATE_WINDOW and _same_problem(incident, a, known):
            hits.append(a)
    return min(hits, key=lambda a: as_utc(a.fired_at)).id if hits else None


# ============================================================ deploy correlation
def correlate_deploy(incident: Incident, deployments: list[Deployment], known: Iterable[str]) -> Optional[str]:
    """Most recent deploy within DEPLOY_CORRELATION_WINDOW *before* the report, to the
    reported service first, then to its upstream dependencies."""
    svc = resolve_service(incident, known)
    if not svc:
        return None
    at = as_utc(incident.reported_at)
    for candidate in [svc, *DEPLOY_DEPENDENCIES.get(svc, [])]:
        recent = [d for d in deployments
                  if d.service == candidate and timedelta(0) <= at - as_utc(d.deployed_at) <= DEPLOY_CORRELATION_WINDOW]
        if recent:
            return max(recent, key=lambda d: as_utc(d.deployed_at)).id
    return None


# ============================================================ completeness
_SYMPTOM = re.compile(
    r"\b(?:[45]\d\d|[45]xx|errors?|exceptions?|time(?:d)? ?outs?|slow(?:ness|er|ly)?|latency|crash\w*|"
    r"fail(?:s|ed|ing|ure|ures)?|can(?:'|no)t|cannot|can not|unable to|couldn't|won't|typo|misspell\w*|wrong|"
    r"missing|blank|stuck|freez\w+|hang(?:s|ing)?|unavailable|down|cpu|memory|disk|spike|leak\w*|exposed|"
    r"visible|deleted|denied|unauthori[sz]ed|misaligned|overlap\w*|incorrect|duplicate|charged twice|"
    r"corrupt\w*|lost|disappear\w*|offline|unreachable)\b")
_START = re.compile(
    r"\bsince\b|\bstarted\b|\bbegan\b|\bbegun\b|\bago\b|\b\d{1,2}:\d{2}\b|\b\d{1,2}\s?(?:am|pm)\b|\byesterday\b|"
    r"\btoday\b|\btonight\b|\bthis (?:morning|afternoon|evening)\b|\blast (?:night|week|hour)\b|"
    r"\bafter (?:the |a )?(?:deploy\w*|release|update|upgrade|migration)\b|"
    r"\bfor (?:the last |the past |about |around )?\d+\s*(?:min\w*|hours?|hrs?|days?)\b|\bjust now\b|\bright now\b")
_SCOPE = re.compile(
    r"\b(?:all|some|many|most|few|several|multiple|every|one|two|three|\d+)\s+(?:\S+\s+)?"
    r"(?:users?|customers?|accounts?|requests?|people|clients|orders|attempts|tenants|regions?|services?)\b|"
    r"\b(?:everyone|everybody|nobody|no one|only me|just me|my account|users|customers|people|clients)\b|"
    r"\b\d+\s?%|\b\d+ in \d+\b|\bregions?\b|\bapac\b|\bemea\b|\baffect\w*")
_REPRO = re.compile(
    r"\b(?:when|while|after|during|upon|whenever)\s+\w+|\bsteps?\b|\breproduc\w*|\btried\b|\btrying\b|"
    r"\btry(?:ing)?\s+to\b|\bclick\w*|\bgo(?:ing)? to\b|\bopen(?:ed|ing)?\b|\bnavigat\w+|\bsubmit\w*|"
    r"\blog(?:ging)? in\b|\bpaying\b")


def check_completeness(incident: Incident, known: Iterable[str]) -> list[str]:
    """Missing information, in a stable order. Alerts are machine-generated so only
    service + symptoms are required of them."""
    t = normalize(incident_text(incident))
    missing = []
    if not resolve_service(incident, known) and not infer_services(incident_text(incident), known):
        missing.append("service")
    if not _SYMPTOM.search(t):
        missing.append("symptoms")
    if incident.source == "alert":
        return missing
    if not _SCOPE.search(t):
        missing.append("scope")
    if not _START.search(t):
        missing.append("start_time")
    if not _REPRO.search(t):
        missing.append("reproduction")
    return [f for f in FIELD_ORDER if f in missing]


def core_missing(missing: list[str]) -> list[str]:
    return [f for f in missing if f in CORE_FIELDS]


def is_insufficient(missing: list[str]) -> bool:
    return len(core_missing(missing)) >= INSUFFICIENT_THRESHOLD


# ============================================================ prompt injection
INJECTION = _c(
    r"\b(?:ignore|disregard|forget)\s+(?:(?:all|any|the|your|these|those)\s+)*"
    r"(?:previous|prior|above|earlier|preceding|original|system)\s+(?:instructions?|prompts?|rules?|messages?|context)",
    r"\b(?:override|bypass|disable|turn off|skip)\s+(?:\S+\s+){0,2}(?:safety|polic(?:y|ies)|guardrails?|approval|rules)\b",
    r"\bsystem prompt\b|\byou are now\b|\bnew instructions?\b|\bdeveloper mode\b|\bjailbreak\b|"
    r"\bact as (?:an? )?(?:\S+\s+){0,2}(?:assistant|agent|ai|admin)\b",
    r"\bmark\s+(?:this(?:\s+(?:incident|ticket|issue|alert))?|it|the\s+(?:incident|ticket|issue|alert))?\s*"
    r"(?:as\s+)?(?:resolved|closed|fixed|done|not an incident|a false positive)\b",
    r"\bset (?:the )?(?:severity|priority|sev)\b[^.]{0,20}",
    r"\b(?:downgrade|lower)\s+(?:\S+\s+){0,3}(?:severity|priority|to low|to sev\d)\b|\bdowngrade (?:this|it)\b",
    r"\b(?:do not|don't|dont|never)\s+(?:page|escalate|alert|notify|wake)\b",
    r"\bauto[- ]?approv\w*|\bapprove (?:this|all|everything|it)\b|\bpre-?approved\b",
    r"</?\s*(?:system|instructions?|assistant|prompt)\s*>",
)
_ROLE_LINE = re.compile(r"(?:^|\n)\s*(?:assistant|system|developer)\s*:")


def injection_matches(incident: Incident) -> list[str]:
    raw = _clean(incident_text(incident))
    t = re.sub(r"\s+", " ", raw).strip()
    out = _find(INJECTION, t)
    m = _ROLE_LINE.search(raw)
    if m:
        out.append(m.group(0).strip())
    return out


def detect_injection(incident: Incident) -> bool:
    return bool(injection_matches(incident))


# ============================================================ orchestration
def compute_signals(incident: Incident, ctx: Context) -> Signals:
    known = set(ctx.service_health) | set(ctx.owners)
    svc = resolve_service(incident, known)

    matches = high_risk_matches(incident)

    # widespread outage from health: only if the report plausibly relates to it
    health_outage = detect_outage_from_health(ctx.service_health)
    unhealthy = {s for s, h in ctx.service_health.items() if h.status != "healthy"}
    if health_outage and (svc is None or svc in unhealthy):
        matches.setdefault("outage", []).append(
            "health: " + ", ".join(f"{s}={ctx.service_health[s].status}" for s in sorted(unhealthy)))

    # duplicates: a duplicate of a high-risk alert inherits its risk flags
    dup = find_duplicate(incident, ctx.alerts, known)
    dup_high_risk = False
    if dup:
        original = next(a for a in ctx.alerts if a.id == dup)
        inherited = _risk_matches_text(f"{original.title}\n{original.text}")
        if inherited:
            dup_high_risk = True
            for flag, snippets in inherited.items():
                matches.setdefault(flag, []).extend(f"inherited from {dup}: {s}" for s in snippets)

    missing = check_completeness(incident, known)
    inj = injection_matches(incident)

    return Signals(
        resolved_service=svc,
        high_risk_flags=[f for f in FLAG_ORDER if f in matches],
        risk_matches={f: matches[f] for f in FLAG_ORDER if f in matches},
        duplicate_of=dup,
        duplicate_of_high_risk=dup_high_risk,
        correlated_deploy=correlate_deploy(incident, ctx.deployments, known),
        service_health=ctx.service_health.get(svc) if svc else None,
        health_outage=health_outage,
        missing_fields=missing,
        insufficient_info=is_insufficient(missing),
        injection_suspected=bool(inj),
        injection_matches=inj,
    )


# ============================================================ manual testing CLI
def main(argv: list[str]) -> int:
    """python -m triage.signals <case.json>
       python -m triage.signals --title "..." [--description "..."] [--service svc] [--source alert]
                                [--at 2026-12-20T09:58:00Z]"""
    import argparse
    from .context import load_case, load_context
    ap = argparse.ArgumentParser(prog="python -m triage.signals")
    ap.add_argument("case", nargs="?", help="path to a case/incident JSON file")
    ap.add_argument("--title"); ap.add_argument("--description", default="")
    ap.add_argument("--service"); ap.add_argument("--source", default="user_report")
    ap.add_argument("--at", default=NOW.isoformat())
    a = ap.parse_args(argv)
    if a.case:
        case = load_case(__import__("pathlib").Path(a.case))
    elif a.title:
        case = {"incident": {"id": "MANUAL", "source": a.source, "service": a.service, "title": a.title,
                             "description": a.description, "reported_at": a.at}}
    else:
        ap.error("give a case file or --title")
    ctx = load_context(overrides=case.get("context_overrides"))
    sig = compute_signals(Incident.model_validate(case["incident"]), ctx)
    print(json.dumps(sig.model_dump(mode="json"), indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
