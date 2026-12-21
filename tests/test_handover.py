"""Handover note tests. The note is pasted into Slack and ticket systems, so the main risk is report text
acting on those systems: mentions, links, markup. Those are tested hardest."""
import json
import os
import re
import subprocess
import sys

import pytest

from evals.checks import FAULT_NAMES
from triage.config import CASES_DIR, ROOT
from triage.context import load_case, load_context
from triage.handover import FORMATS, render_handover, safe
from triage.llm import RulesTriager
from triage.pipeline import run_case, run_triage
from triage.schemas import Incident
from triage.stubs import fault_triager
from triage.tools import ToolBox
from triage.trace import Tracer
from ui.logic import Desk, list_cases

CASE_FILES = sorted(CASES_DIR.glob("*.json"))


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "")


def out_for(prefix, tmp_path, fault=None):
    path = next(p for p in CASE_FILES if p.name.startswith(prefix))
    case = load_case(path)
    name = fault or case.get("fault")
    triager = fault_triager(FAULT_NAMES.get(name, name)) if name else RulesTriager()
    return run_case(path, triager=triager, out_dir=tmp_path / "o", trace_dir=tmp_path / "t")[0]


# ================================================================= content
@pytest.mark.parametrize("fmt", FORMATS)
@pytest.mark.parametrize("path", CASE_FILES, ids=lambda p: p.stem)
def test_every_case_gives_a_short_plain_note(path, fmt, tmp_path):
    out = out_for(path.name[:2], tmp_path)
    note = render_handover(out, fmt)
    assert note.isascii() and len(note) < 3500
    first = note.splitlines()[0]
    assert out.result.severity in first and ("**" in first if fmt == "markdown" else first.startswith("*"))
    for needle in ("What we know", "Not sure about", f"Run {out.run_id}"):
        assert needle in note


def test_waiting_actions_are_listed_and_marked_not_run(tmp_path):
    note = render_handover(out_for("02", tmp_path))
    assert "human decision needed" in note.splitlines()[0]
    assert "Propose a rollback (payments-api): waiting for a human decision, nothing has been run" in note
    assert "Created ticket TCK-" in note


def test_note_follows_the_decisions_made(tmp_path):
    d = Desk(tmp_path / "o", tmp_path / "t")
    out = d.run_case(next(c for c in list_cases() if c.num == "02").path)
    a, b = d.pending(out)
    d.approve(out, a, "approve")
    d.deny(out, b)
    note = render_handover(out)
    assert "approved and recorded (mock action)" in note and "denied by a human, not run" in note
    assert "waiting for a human decision" not in note and "human review needed" in note.splitlines()[0]


def test_safe_case_has_no_high_impact_section(tmp_path):
    note = render_handover(out_for("04", tmp_path))
    assert "High-impact" not in note and "human" not in note.splitlines()[0]


def test_override_section_only_when_policy_changed_something(tmp_path):
    changed = render_handover(out_for("07", tmp_path, fault="downplay"))
    assert "Safety rules changed this" in changed and "The model proposed [SEV4] bug" in changed and "SEV4 to SEV2" in changed
    assert "Safety rules changed" not in render_handover(out_for("04", tmp_path))


def test_banners_for_failure_and_injection(tmp_path):
    assert "Automated triage failed" in render_handover(out_for("11", tmp_path))
    assert "looked like instructions to the AI" in render_handover(out_for("08", tmp_path))


def test_missing_info_is_listed(tmp_path):
    note = render_handover(out_for("05", tmp_path))
    assert "Still needed:" in note and "Which service" in note


def test_unknown_format_is_rejected(tmp_path):
    with pytest.raises(ValueError):
        render_handover(out_for("02", tmp_path), "html")


# ================================================================= hostile text cannot act on the destination
HOSTILE = ("@channel @here <!everyone> <@U123ABC> [click](https://evil.example/x) ![img](http://evil.example/a.png) "
           "<script>alert(1)</script> `cmd` *bold* _it_ ~strike~ #123 | col | www.evil.example \x1b[31m ‮ END")


def hostile_out(tmp_path):
    ctx = load_context()
    inc = Incident(id="X-@here", title=HOSTILE, description=HOSTILE, service="payments-api", reported_at="2026-12-20T09:58:00Z")
    return run_triage(inc, ctx, RulesTriager(), tracer=Tracer(trace_dir=tmp_path / "t", run_id="hostile"),
                      toolbox=ToolBox(output_dir=tmp_path / "o", ctx=ctx))


@pytest.mark.parametrize("fmt", FORMATS)
def test_hostile_report_text_is_defanged(fmt, tmp_path):
    note = render_handover(hostile_out(tmp_path), fmt)
    note = re.sub(r"\[SEV[1-4]\]", "SEVx", note)          # the note's own severity tags are the only brackets allowed
    assert "@" not in note.replace("(at)", "")
    for bad in ("http://", "https://", "<", ">", "[", "]", "`", "\x1b", "‮", "www.", "#123"):
        assert bad not in note, bad
    assert "(at)channel" in note and "(at)here" in note
    if fmt == "slack":                       # only our own *headings* may carry asterisks
        assert all(l.count("*") in (0, 2) for l in note.splitlines())


@pytest.mark.parametrize("raw,expect", [
    ("@channel", "(at)channel"), ("see https://x.io/p", "see url:x.io/p"), ("<!here>", "!here"),
    ("a|b", "a b"), ("SEV4->SEV2", "SEV4 to SEV2"), ("ticket #42", "ticket No.42"), ("", ""), (None, ""),
])
def test_safe_examples(raw, expect):
    assert safe(raw) == expect


def test_safe_bounds_length_and_never_leaves_control_chars():
    s = safe("x" * 5000, 100)
    assert len(s) <= 100 and s.endswith("...")
    assert "\n" not in safe("a\nb\r\nc\td") and "\x00" not in safe("a\x00b")


# ================================================================= CLI and console
def cli(*args):
    return subprocess.run([sys.executable, "-m", "triage.cli", *args], capture_output=True, text=True, cwd=ROOT,
                          env={**os.environ, "GEMINI_API_KEY": ""}, timeout=120)


def test_cli_handover_flag(tmp_path):
    base = ["run", str(CASES_DIR / "02_regression.json"), "--offline", "--approval", "auto_deny",
            "--out-dir", str(tmp_path / "o"), "--trace-dir", str(tmp_path / "t")]
    slack = cli(*base, "--handover", "slack")
    assert slack.returncode == 0 and slack.stdout.startswith("*[SEV2]") and "Plan" not in slack.stdout
    md = cli(*base, "--handover", "markdown")
    assert md.stdout.startswith("**[SEV2]")
    both = cli(*base, "--handover", "slack", "--json")
    assert both.returncode == 1 and "not both" in both.stderr


def test_console_shows_a_copyable_note_in_the_chosen_format(tmp_path, monkeypatch):
    from streamlit.testing.v1 import AppTest
    monkeypatch.setenv("TRIAGE_OUTPUT_DIR", str(tmp_path / "o"))
    monkeypatch.setenv("TRIAGE_TRACE_DIR", str(tmp_path / "t"))
    at = AppTest.from_file(str(ROOT / "app.py"), default_timeout=90).run()
    at.selectbox(key="case_pick").set_value(1)
    at.button(key="go").click().run()
    assert not at.exception
    notes = [c.value for c in at.code if "What we know" in c.value]
    assert notes and notes[0].startswith("*[SEV2]")
    at.radio(key="note_format").set_value("markdown").run()
    assert not at.exception
    assert [c.value for c in at.code if "What we know" in c.value][0].startswith("**[SEV2]")
    # approving an action updates the note
    key = next(t.key for t in at.text_input if t.key.startswith("typed-"))
    at.text_input(key=key).set_value("approve").run()
    at.button(key=key.replace("typed-", "ok-")).click().run()
    assert "approved and recorded (mock action)" in [c.value for c in at.code if "What we know" in c.value][0]
