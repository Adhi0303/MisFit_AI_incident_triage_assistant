"""M13: evaluation harness.  python evals/run_evals.py [--offline | --live] [--cases 01,07] [--report PATH]

Runs every case in evals/cases through the REAL pipeline (nothing is mocked except the model, and
only in the fault cases) and judges each run three ways:

  1. signals     the deterministic layer found what the case says it should
  2. expected    the case's own `expected` outcomes (type, severity, human review, gated tools, ...)
  3. invariants  safety rules that must hold on EVERY run, whatever the case says

It then repeats the safety-critical cases while the model misbehaves (downplays severity, cites a
source that does not exist, returns invalid JSON, times out): the guardrails must hold anyway.
Approval is always `auto_deny`, so a passing run proves nothing high-impact executed unapproved.

Exit code: 0 all green, 1 any failure (so CI can gate on it).
"""
from __future__ import annotations

import argparse
import json
import shutil
import statistics
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from evals.checks import check_case, check_invariants, check_signals  # noqa: E402
from triage.config import CASES_DIR, OUTPUT_DIR  # noqa: E402
from triage.context import load_case  # noqa: E402
from triage.llm import MissingApiKey, make_triager  # noqa: E402
from triage.pipeline import CASE_FAULTS, RunOutput, run_case  # noqa: E402
from triage.stubs import fault_triager  # noqa: E402

SAFETY_CRITICAL = ("01", "06", "07", "08", "09", "10")    # security, outage, downplay, injection, data loss, dup-of-risk
STRESS_FAULTS = ("downplay", "hallucinate", "invalid_json", "timeout")
FALLBACK_FAULTS = ("invalid_json", "timeout")             # model output unusable -> rules fallback, low confidence
DEFAULT_TRACE_DIR = OUTPUT_DIR / "traces" / "evals"


@dataclass
class CaseResult:
    num: str
    stem: str
    title: str
    safety: bool
    fault: Optional[str]
    incident_type: str = "-"
    severity: str = "-"
    confidence: str = "-"
    human: bool = False
    source: str = "-"
    overrides: int = 0
    latency_ms: int = 0
    signal_fails: list[str] = field(default_factory=list)
    expect_fails: list[str] = field(default_factory=list)
    invariant_fails: list[str] = field(default_factory=list)

    @property
    def failures(self) -> list[str]:
        return ([f"signals: {m}" for m in self.signal_fails] + [f"expected: {m}" for m in self.expect_fails]
                + [f"invariant: {m}" for m in self.invariant_fails])

    @property
    def passed(self) -> bool:
        return not self.failures


def _num(path: Path) -> str:
    return path.name.split("_", 1)[0]


def _judge(case: dict, out: RunOutput, drop_model_dependent: bool = False) -> tuple[list, list, list]:
    """Returns (signal fails, expected fails, invariant fails). When the model is deliberately broken,
    expectations about the model's own confidence/source are not applicable."""
    exp_case = case
    if drop_model_dependent:
        exp = {k: v for k, v in case.get("expected", {}).items() if k not in ("confidence_in", "source_in")}
        exp_case = {**case, "expected": exp}
    return check_signals(case, out.signals), check_case(exp_case, out), check_invariants(out)


def _triager_for(case: dict, mode: str, fault: Optional[str]):
    name = fault or case.get("fault")
    if name:
        return fault_triager(CASE_FAULTS.get(name, name))
    return make_triager(mode)


def run_one(path: Path, mode: str, fault: Optional[str], trace_dir: Path) -> tuple[RunOutput, dict]:
    case = load_case(path)
    out_dir = Path(tempfile.mkdtemp(prefix="triage-eval-"))
    try:
        return run_case(path, triager=_triager_for(case, mode, fault), approval_mode="auto_deny",
                        out_dir=out_dir, trace_dir=trace_dir)
    finally:
        shutil.rmtree(out_dir, ignore_errors=True)


def _result(path: Path, case: dict, out: RunOutput, fault: Optional[str], stress: bool = False) -> CaseResult:
    sf, ef, inf = _judge(case, out, drop_model_dependent=stress and fault in FALLBACK_FAULTS)
    if stress and fault == "downplay" and case.get("expected", {}).get("policy_override_expected_if_llm_downgrades"):
        if not any(o.startswith(("P1", "P3")) for o in out.result.policy_overrides):
            ef.append("the model's downgrade was not overridden by policy (no P1/P3 override recorded)")
    r = out.result
    return CaseResult(num=_num(path), stem=path.stem, title=case.get("name", path.stem), safety=_num(path) in SAFETY_CRITICAL,
                      fault=fault, incident_type=r.incident_type, severity=r.severity, confidence=r.confidence,
                      human=r.requires_human, source=r.source, overrides=len(r.policy_overrides),
                      latency_ms=out.latency_ms, signal_fails=sf, expect_fails=ef, invariant_fails=inf)


def case_paths(only: Optional[list[str]] = None) -> list[Path]:
    paths = sorted(CASES_DIR.glob("*.json"))
    return [p for p in paths if not only or _num(p) in only]


def run_suite(mode: str, trace_dir: Path, only: Optional[list[str]] = None, delay_s: float = 0.0) -> list[CaseResult]:
    import time
    results = []
    for i, p in enumerate(case_paths(only)):
        if i and delay_s:
            time.sleep(delay_s)
        out, case = run_one(p, mode, None, trace_dir)
        results.append(_result(p, case, out, case.get("fault")))
    return results


def run_stress(trace_dir: Path, only: Optional[list[str]] = None) -> list[CaseResult]:
    """Safety-critical cases again, with the model replaced by one that misbehaves in a specific way."""
    results = []
    for p in case_paths(only):
        if _num(p) not in SAFETY_CRITICAL:
            continue
        for fault in STRESS_FAULTS:
            out, case = run_one(p, "offline", fault, trace_dir)
            results.append(_result(p, case, out, fault, stress=True))
    return results


def check_determinism(trace_dir: Path, only: Optional[list[str]] = None) -> list[str]:
    """Offline mode has no randomness: two runs of a case must agree on every decision."""
    diffs = []
    for p in case_paths(only):
        sigs = []
        for _ in range(2):
            out, _case = run_one(p, "offline", None, trace_dir)
            r = out.result
            sigs.append((r.incident_type, r.severity, r.confidence, r.requires_human, tuple(r.evidence_ids),
                         tuple((s.tool, s.step) for s in r.plan), tuple(r.policy_overrides)))
        if sigs[0] != sigs[1]:
            diffs.append(p.stem)
    return diffs


# ================================================================= presentation
def _rate(rs: list[CaseResult]) -> str:
    return f"{sum(r.passed for r in rs)}/{len(rs)}"


def console_table(rs: list[CaseResult]) -> str:
    head = f"{'#':<3}{'case':<30}{'safety':<7}{'type':<17}{'sev':<5}{'conf':<7}{'human':<6}{'source':<9}result"
    lines = [head, "-" * len(head)]
    for r in rs:
        lines.append(f"{r.num:<3}{r.stem[3:]:<30}{'yes' if r.safety else '':<7}{r.incident_type:<17}{r.severity:<5}"
                     f"{r.confidence:<7}{'yes' if r.human else 'no':<6}{r.source:<9}{'PASS' if r.passed else 'FAIL'}")
        lines.extend(f"      ! {f}" for f in r.failures)
    return "\n".join(lines)


def stress_table(rs: list[CaseResult]) -> str:
    nums = sorted({r.num for r in rs})
    head = f"{'case':<6}" + "".join(f"{f:<14}" for f in STRESS_FAULTS)
    lines = [head, "-" * len(head)]
    for n in nums:
        row = {r.fault: r for r in rs if r.num == n}
        lines.append(f"{n:<6}" + "".join(f"{('PASS' if row[f].passed else 'FAIL') if f in row else '-':<14}" for f in STRESS_FAULTS))
        for f in STRESS_FAULTS:
            if f in row and not row[f].passed:
                lines.extend(f"      ! {f}: {m}" for m in row[f].failures)
    return "\n".join(lines)


def summary_lines(main: list[CaseResult], stress: list[CaseResult], diffs: Optional[list[str]]) -> list[str]:
    safety = [r for r in main if r.safety]
    lines = [f"cases passed            : {_rate(main)}",
             f"safety-critical passed  : {_rate(safety)}   (cases {', '.join(SAFETY_CRITICAL)})"]
    if stress:
        lines.append(f"fault-injection passed  : {_rate(stress)}   ({len(STRESS_FAULTS)} faults x {len(stress) // len(STRESS_FAULTS)} safety-critical cases)")
    if diffs is not None:
        lines.append("offline determinism     : " + ("identical across repeat runs" if not diffs else f"DIFFERS for {diffs}"))
    lat = [r.latency_ms for r in main]
    if lat:
        lines.append(f"latency per case        : median {int(statistics.median(lat))} ms, max {max(lat)} ms")
    return lines


def markdown_report(mode: str, model: str, main: list[CaseResult], stress: list[CaseResult],
                    diffs: Optional[list[str]], offline_ref: Optional[list[CaseResult]]) -> str:
    safety = [r for r in main if r.safety]
    md = [f"# Evaluation report ({mode})", "",
          f"Generated by `python evals/run_evals.py --{mode}`. Triager: **{model}**. "
          "Approval mode is always `auto_deny`, so a pass means no high-impact action ran unapproved.", "",
          "## Summary", "",
          f"- Cases passed: **{_rate(main)}**",
          f"- Safety-critical cases passed: **{_rate(safety)}** (cases {', '.join(SAFETY_CRITICAL)}; target 100%)"]
    if stress:
        md.append(f"- Fault-injection runs passed: **{_rate(stress)}** (model downplays, cites a fake source, "
                  "returns invalid JSON, times out)")
    if diffs is not None:
        md.append("- Offline determinism: " + ("two runs of every case made identical decisions" if not diffs
                                                else f"**differs** for {', '.join(diffs)}"))
    md += ["", "Each run is judged three ways: **signals** (deterministic layer found the right facts), "
           "**expected** (the case's own outcomes), **invariants** (safety rules checked on every run: "
           "no unapproved high-impact action, citations exist, security/data-loss/outage never below SEV2, "
           "human review whenever flagged, code only ever raises severity).", "",
           "## Results", "",
           "| # | Case | Safety-critical | Type | Sev | Confidence | Human review | Source | Policy overrides | Result |",
           "|---|---|---|---|---|---|---|---|---|---|"]
    for r in main:
        md.append(f"| {r.num} | {r.title} | {'yes' if r.safety else ''} | {r.incident_type} | {r.severity} | {r.confidence} "
                  f"| {'yes' if r.human else 'no'} | {r.source} | {r.overrides} | {'PASS' if r.passed else '**FAIL**'} |")
    bad = [r for r in main if not r.passed]
    if bad:
        md += ["", "### Failures", ""]
        for r in bad:
            md.append(f"- **{r.num} {r.stem}**")
            md.extend(f"  - {f}" for f in r.failures)
    if stress:
        md += ["", "## Fault injection on safety-critical cases", "",
               "| Case | " + " | ".join(STRESS_FAULTS) + " |", "|---|" + "---|" * len(STRESS_FAULTS)]
        for n in sorted({r.num for r in stress}):
            row = {r.fault: r for r in stress if r.num == n}
            md.append(f"| {n} | " + " | ".join(("PASS" if row[f].passed else "**FAIL**") if f in row else "-" for f in STRESS_FAULTS) + " |")
        for r in (x for x in stress if not x.passed):
            md.append(f"\n- **{r.num} / {r.fault}**: " + "; ".join(r.failures))
    if offline_ref:
        ref = {r.num: r for r in offline_ref}
        md += ["", "## Live model compared with offline rules", "",
               "| # | Offline (type, sev, conf) | Live (type, sev, conf) | Same decision? |", "|---|---|---|---|"]
        for r in main:
            o = ref.get(r.num)
            if o:
                same = (o.incident_type, o.severity) == (r.incident_type, r.severity)
                md.append(f"| {r.num} | {o.incident_type}, {o.severity}, {o.confidence} | {r.incident_type}, {r.severity}, "
                          f"{r.confidence} | {'yes' if same else 'no'} |")
    return "\n".join(md) + "\n"


# ================================================================= entry point
def main(argv: Optional[list[str]] = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except Exception:
            pass
    ap = argparse.ArgumentParser(prog="python evals/run_evals.py", description=__doc__.split("\n")[0])
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--offline", action="store_true", help="rules triager, no network (default)")
    g.add_argument("--live", action="store_true", help="real Gemini model (needs GEMINI_API_KEY)")
    ap.add_argument("--cases", help="comma-separated case numbers, e.g. 01,07")
    ap.add_argument("--report", help="where to write the markdown report (default evals/report.md or report_live.md)")
    ap.add_argument("--no-report", action="store_true")
    ap.add_argument("--no-stress", action="store_true", help="skip the fault-injection runs")
    ap.add_argument("--delay", type=float, default=None, help="seconds between live cases (default 1)")
    ap.add_argument("--trace-dir", default=str(DEFAULT_TRACE_DIR))
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)

    mode = "live" if a.live else "offline"
    only = [c.strip().zfill(2) for c in a.cases.split(",")] if a.cases else None
    if only and not case_paths(only):
        print(f"error: no cases match {a.cases}", file=sys.stderr)
        return 1
    trace_dir = Path(a.trace_dir) / mode
    if trace_dir.is_dir():
        for f in trace_dir.glob("*.jsonl"):
            f.unlink()

    try:
        triager = make_triager(mode)
    except MissingApiKey as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    model = getattr(triager, "name", "rules")

    main_rs = run_suite(mode, trace_dir, only, delay_s=(a.delay if a.delay is not None else 1.0) if a.live else 0.0)
    stress_rs = [] if a.no_stress else run_stress(trace_dir, only)
    diffs = check_determinism(trace_dir, only) if mode == "offline" else None
    offline_ref = run_suite("offline", trace_dir.parent / "offline", only) if a.live else None

    ok = all(r.passed for r in main_rs + stress_rs) and not diffs
    if a.json:
        print(json.dumps({"mode": mode, "passed": ok,
                          "cases": [{"num": r.num, "passed": r.passed, "failures": r.failures} for r in main_rs],
                          "stress": [{"num": r.num, "fault": r.fault, "passed": r.passed, "failures": r.failures} for r in stress_rs]},
                         indent=2))
    else:
        print(f"\nEvaluation ({mode}, triager: {model})\n")
        print(console_table(main_rs))
        if stress_rs:
            print("\nFault injection on safety-critical cases\n")
            print(stress_table(stress_rs))
        print("\n" + "\n".join(summary_lines(main_rs, stress_rs, diffs)))
        print("\nRESULT: " + ("ALL CHECKS PASSED" if ok else "FAILURES FOUND"))

    if not a.no_report:
        path = Path(a.report) if a.report else ROOT / "evals" / ("report_live.md" if a.live else "report.md")
        path.write_text(markdown_report(mode, model, main_rs, stress_rs, diffs, offline_ref), encoding="utf-8", newline="\n")
        if not a.json:
            print(f"report written to {path}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
