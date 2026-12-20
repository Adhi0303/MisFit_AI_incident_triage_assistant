"""M12 tests: the on-call report. Most important first, plain ASCII, honest about what the model
proposed vs what policy changed, and about what is waiting for a human."""
import re

import pytest

from evals.checks import FAULT_NAMES
from triage.config import CASES_DIR
from triage.context import load_case
from triage.llm import RulesTriager
from triage.pipeline import run_case
from triage.render import render_report
from triage.stubs import StubTriager, downplay, fault_triager

CASE_FILES = sorted(CASES_DIR.glob("*.json"))
ANSI = re.compile(r"\x1b\[[0-9;]*m")


def out_for(prefix, tmp_path, triager=None, approval="auto_deny", **kw):
    path = next(p for p in CASE_FILES if p.name.startswith(prefix))
    case = load_case(path)
    if triager is None:
        triager = fault_triager(FAULT_NAMES[case["fault"]]) if "fault" in case else RulesTriager()
    return run_case(path, triager=triager, approval_mode=approval, out_dir=tmp_path / "o",
                    trace_dir=tmp_path / "t", **kw)[0]


def report(prefix, tmp_path, **kw):
    return render_report(out_for(prefix, tmp_path, **kw), color=False)


def test_header_is_the_first_line_and_says_when_a_human_must_decide(tmp_path):
    r = report("01", tmp_path)
    first = r.splitlines()[0]
    assert first.startswith("[SEV1] SECURITY/PRIVACY") and "confidence:" in first and "HUMAN DECISION REQUIRED" in first


def test_low_severity_report_does_not_cry_wolf(tmp_path):
    r = report("04", tmp_path)
    assert r.splitlines()[0].startswith("[SEV4]") and "HUMAN DECISION REQUIRED" not in r.splitlines()[0]
    assert "WAITING" not in r


def test_evidence_section_lists_cited_ids_with_kind_and_text(tmp_path):
    r = report("02", tmp_path)
    assert re.search(r"DEP-55\s+deployment", r) and re.search(r"RB-1\s+runbook", r) and "4.1.0" in r


def test_says_so_when_nothing_relevant_was_found(tmp_path):
    r = report("05", tmp_path)
    assert "no relevant runbook or past incident" in r.lower() and "(none cited)" in r


def test_uncertainty_and_missing_information_are_shown(tmp_path):
    r = report("05", tmp_path)
    assert "Uncertain" in r and "Missing" in r and "Which service" in r


def test_plan_shows_status_of_every_step(tmp_path):
    r = report("01", tmp_path)
    assert re.search(r"\[DONE\].*create_ticket", r)
    assert re.search(r"\[WAITING FOR YOU\].*escalate_security", r)
    assert "[MANUAL]" in r


def test_denied_and_refused_steps_are_labelled(tmp_path):
    r = report("02", tmp_path, approval="interactive",
               approval_kwargs=dict(input_fn=lambda p: "no", output_fn=lambda *_: None, is_tty=lambda: True))
    assert "[DENIED]" in r and "denied by you" in r.lower()


def test_policy_overrides_are_shown_with_what_the_model_proposed(tmp_path):
    r = report("07", tmp_path, triager=downplay("SEV4", "bug"))
    assert "Model proposed [SEV4] bug" in r and "final [SEV2] security_privacy" in r
    assert "P1 severity raised" in r and "changed by safety policy" in r.lower()


def test_no_policy_section_when_nothing_was_overridden(tmp_path):
    assert "safety policy" not in report("04", tmp_path)


def test_fallback_banner_when_the_model_failed(tmp_path):
    r = report("11", tmp_path)
    assert "!! AUTOMATED TRIAGE FAILED" in r and "read the original report" in r.lower()


def test_injection_banner(tmp_path):
    r = report("08", tmp_path)
    assert "!!" in r and "instruction" in r.lower() and "ignored" in r.lower()


def test_what_the_human_must_do_next_is_spelled_out(tmp_path):
    r = report("06", tmp_path)
    assert "Awaiting your decision" in r and "page_owner" in r and "--approval interactive" in r


def test_footer_has_run_id_and_trace_path(tmp_path):
    o = out_for("02", tmp_path)
    r = render_report(o, color=False)
    assert o.run_id in r and "Trace:" in r and ".jsonl" in r and "python -m triage.cli trace" in r


def test_pipeline_error_banner(tmp_path, monkeypatch):
    import triage.pipeline as pl
    monkeypatch.setattr(pl, "retrieve", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("kaboom")))
    r = report("02", tmp_path)
    assert "!! PIPELINE ERROR" in r and "kaboom" in r and "HUMAN DECISION REQUIRED" in r


def test_report_is_pure_ascii_and_bounded_width(tmp_path):
    for prefix in ("01", "02", "06", "08"):
        r = report(prefix, tmp_path)
        assert r.isascii()
        assert max(len(l) for l in r.splitlines() if "Trace:" not in l) <= 110


def test_untrusted_text_cannot_inject_terminal_escapes(tmp_path):
    from triage.pipeline import run_triage
    from triage.context import load_context
    from triage.schemas import Incident
    from triage.tools import ToolBox
    from triage.trace import Tracer
    ctx = load_context()
    inc = Incident(id="X", title="\x1b[2J\x1b[31mPWNED\x07 api key in logs", description="‮ evil",
                   service="payments-api", reported_at="2026-12-20T08:00:00Z")
    o = run_triage(inc, ctx, RulesTriager(), tracer=Tracer(trace_dir=tmp_path, run_id="r"),
                   toolbox=ToolBox(output_dir=tmp_path / "o", ctx=ctx))
    text = render_report(o, color=False)
    assert "\x1b" not in text and "\x07" not in text and "‮" not in text


def test_color_mode_only_adds_ansi_codes(tmp_path):
    o = out_for("01", tmp_path)
    plain, colored = render_report(o, color=False), render_report(o, color=True)
    assert "\x1b[" in colored and ANSI.sub("", colored) == plain


@pytest.mark.parametrize("path", CASE_FILES, ids=lambda p: p.stem)
def test_every_case_renders(path, tmp_path):
    case = load_case(path)
    triager = fault_triager(FAULT_NAMES[case["fault"]]) if "fault" in case else RulesTriager()
    o = run_case(path, triager=triager, approval_mode="auto_deny", out_dir=tmp_path / "o", trace_dir=tmp_path / "t")[0]
    r = render_report(o, color=False)
    assert r.splitlines()[0].startswith("[SEV") and "Plan" in r and "Trace:" in r


def test_long_text_is_wrapped_not_truncated_silently(tmp_path):
    o = out_for("01", tmp_path)
    o.result = o.result.model_copy(update={"summary": "word " * 120})
    r = render_report(o, color=False)
    assert r.count("word") >= 100 or "..." in r
