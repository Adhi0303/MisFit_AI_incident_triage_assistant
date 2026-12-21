"""M15 tests: the web console. Logic and HTML are tested directly; the page itself is driven with
Streamlit's AppTest (clicks, typing) so approvals are tested the way a person would use them."""
import json
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

from triage.context import load_context
from triage.config import CASES_DIR
from triage.llm import RulesTriager
from triage.schemas import Incident
from ui import components as C
from ui.logic import (ConsoleError, Desk, build_incident, case_incident_fields, list_cases, read_records,
                      reference_tables)

APP = str(Path(__file__).resolve().parent.parent / "app.py")


@pytest.fixture(autouse=True)
def offline(monkeypatch, tmp_path):
    monkeypatch.setenv("GEMINI_API_KEY", "")
    monkeypatch.setenv("TRIAGE_OUTPUT_DIR", str(tmp_path / "o"))
    monkeypatch.setenv("TRIAGE_TRACE_DIR", str(tmp_path / "t"))


def desk(tmp_path):
    return Desk(tmp_path / "o", tmp_path / "t")


def case(num):
    return next(c for c in list_cases() if c.num == num)


# ================================================================= logic
def test_cases_are_listed_with_labels_and_safety_flags():
    cs = list_cases()
    assert len(cs) >= 12 and {c.num for c in cs if c.safety} == {"01", "06", "07", "08", "09", "10"}
    assert all(c.label.startswith(c.num) for c in cs) and next(c for c in cs if c.num == "11").fault == "invalid_json"


def test_case_fields_are_plain_form_values():
    f = case_incident_fields(case("07").path)
    assert "API key" in f["title"] and f["service"] == "payments-api"


def test_build_incident_validation():
    with pytest.raises(ConsoleError, match="title or a description"):
        build_incident("  ", "")
    with pytest.raises(ConsoleError, match="not a valid date"):
        build_incident("x", reported_at="yesterday-ish")
    with pytest.raises(ConsoleError):
        build_incident("x", source="carrier pigeon")
    inc = build_incident("Login broken", reported_at="2026-12-20T09:00:00")
    assert inc.reported_at.tzinfo is not None and inc.id == "ADHOC-1"
    assert build_incident("", "only a description").description == "only a description"


def test_run_case_applies_the_cases_own_fault_and_overrides(tmp_path):
    d = desk(tmp_path)
    assert d.run_case(case("11").path).result.source == "fallback"
    assert d.run_case(case("06").path).signals.health_outage is True       # context_overrides honoured


def test_fault_choice_overrides_the_model(tmp_path):
    out = desk(tmp_path).run_case(case("07").path, fault="downplay")
    assert out.model_result.severity == "SEV4" and out.result.severity == "SEV2"


def test_live_without_a_key_is_a_friendly_error(tmp_path):
    with pytest.raises(ConsoleError, match="GEMINI_API_KEY"):
        desk(tmp_path).run_case(case("02").path, mode="live")


def test_nothing_high_impact_runs_until_a_person_decides(tmp_path):
    d = desk(tmp_path)
    out = d.run_case(case("02").path)
    assert d.pending(out) and not (tmp_path / "o" / "pages.jsonl").exists()
    assert not (tmp_path / "o" / "rollback_proposals.jsonl").exists()


def test_approval_requires_the_typed_word(tmp_path):
    d = desk(tmp_path)
    out = d.run_case(case("02").path)
    i = d.pending(out)[0]
    for wrong in ("", "yes", "y", "ok", "approved", "approve it", "please approve"):
        with pytest.raises(ConsoleError, match="Type the word approve"):
            d.approve(out, i, wrong)
    assert out.calls[i].status == "pending_approval" and not (tmp_path / "o" / "pages.jsonl").exists()


def test_approval_executes_only_that_action_and_is_traced(tmp_path):
    d = desk(tmp_path)
    out = d.run_case(case("02").path)
    pend = d.pending(out)
    tool = out.calls[pend[0]].tool
    done = d.approve(out, pend[0], "  Approve ", "Priya")
    assert done.status == "executed" and out.calls[pend[0]].status == "executed"
    assert all(out.calls[j].status == "pending_approval" for j in pend[1:])        # the other one is untouched
    rec = [r for rows in read_records(tmp_path / "o").values() for r in rows]
    assert any(tool in json.dumps(r) or r.get("id", "").startswith(("PAGE", "RBP")) for r in rec)
    steps = [json.loads(l)["step"] for l in (tmp_path / "t" / f"{out.run_id}.jsonl").read_text().splitlines()]
    assert steps[-2:] == ["approval", "tool_result"] and steps[-3] == "done"
    ev = json.loads((tmp_path / "t" / f"{out.run_id}.jsonl").read_text().splitlines()[-2])["data"]
    assert ev["decision"] == "approved" and ev["decided_by_human"] is True and ev["approver"] == "Priya" and ev["action_key"]


def test_a_decided_action_cannot_be_decided_twice(tmp_path):
    d = desk(tmp_path)
    out = d.run_case(case("02").path)
    i = d.pending(out)[0]
    d.approve(out, i, "approve")
    with pytest.raises(ConsoleError, match="not waiting"):
        d.approve(out, i, "approve")
    with pytest.raises(ConsoleError, match="not waiting"):
        d.deny(out, i)


def test_deny_runs_nothing(tmp_path):
    d = desk(tmp_path)
    out = d.run_case(case("01").path)
    i = d.pending(out)[0]
    done = d.deny(out, i, "Priya")
    assert done.status == "denied" and not (tmp_path / "o" / "escalations.jsonl").exists()


def test_safe_and_missing_actions_cannot_be_approved(tmp_path):
    d = desk(tmp_path)
    out = d.run_case(case("02").path)
    safe = next(i for i, c in enumerate(out.calls) if c.impact == "safe")
    for bad in (safe, -1, 99):
        with pytest.raises(ConsoleError):
            d.approve(out, bad, "approve")


def test_a_run_from_another_session_cannot_be_decided(tmp_path):
    out = desk(tmp_path).run_case(case("02").path)
    other = Desk(tmp_path / "o", tmp_path / "t")
    with pytest.raises(ConsoleError, match="no longer open"):
        other.approve(out, 1, "approve")


def test_reference_tables_cover_all_mock_data():
    t = reference_tables(load_context())
    assert set(t) == {"Service health", "Recent deployments", "Alert history", "Runbooks", "Past incidents"}
    assert all(t.values()) and {"service", "status", "error rate"} <= set(t["Service health"][0])
    json.dumps(t)


def test_read_records_skips_corrupt_lines(tmp_path):
    (tmp_path / "tickets.jsonl").write_text('{"id":"TCK-1"}\nnot json\n{"id":"TCK-2"}\n')
    r = read_records(tmp_path)
    assert [x["id"] for x in r["create_ticket"]] == ["TCK-1", "TCK-2"] and r["page_owner"] == []


# ================================================================= html is escaped
NASTY = '<script>alert(1)</script><img src=x onerror=alert(2)> "quoted" & \x1b[31m'


def nasty_out(tmp_path):
    inc = Incident(id='X"><b>', title=NASTY, description=NASTY, service="payments-api", reported_at="2026-12-20T09:58:00Z")
    return desk(tmp_path).run(inc)


@pytest.mark.parametrize("fn", ["tag_html", "banners_html", "summary_html", "evidence_html", "unknowns_html",
                                "changes_html", "plan_html"])
def test_report_text_cannot_inject_html(fn, tmp_path):
    html = getattr(C, fn)(nasty_out(tmp_path))
    assert "<script" not in html and "<img" not in html and "\x1b" not in html


def test_slip_html_escapes_and_names_the_effect(tmp_path):
    out = nasty_out(tmp_path)
    for i in desk(tmp_path).pending(out):
        h = C.slip_html(out.calls[i], out)
        assert "<script" not in h and "<img" not in h and "high impact" in h and "MOCK" in h


def test_tag_says_what_a_person_must_do(tmp_path):
    d = desk(tmp_path)
    out = d.run_case(case("02").path)
    assert "waiting for your decision" in C.tag_html(out)
    for i in d.pending(out):
        d.deny(out, i)
    assert "waiting for your decision" not in C.tag_html(out) and "review this" in C.tag_html(out)
    assert "No high-impact action" in C.tag_html(d.run_case(case("04").path))


def test_banners_for_fallback_and_injection(tmp_path):
    d = desk(tmp_path)
    assert "Automated triage failed" in C.banners_html(d.run_case(case("11").path))
    assert "instructions to the AI" in C.banners_html(d.run_case(case("08").path))
    assert C.banners_html(d.run_case(case("04").path)) == ""


def test_decision_markers_in_plan(tmp_path):
    d = desk(tmp_path)
    out = d.run_case(case("01").path)
    assert "Waiting for you" in C.plan_html(out) and "Done" in C.plan_html(out) and "Manual step" in C.plan_html(out)


# ================================================================= the page, driven like a person
def fresh():
    at = AppTest.from_file(APP, default_timeout=90).run()
    assert not at.exception, [e.value for e in at.exception]
    return at


def triage(at, num="02", **widgets):
    idx = [c.num for c in list_cases()].index(num)
    at.selectbox(key="case_pick").set_value(idx)
    for k, v in widgets.items():
        (at.selectbox if k in ("fault", "own_service", "own_source") else at.radio)(key=k).set_value(v)
    at.button(key="go").click().run()
    assert not at.exception, [e.value for e in at.exception]
    return at


def html_of(at):
    return "\n".join(m.value for m in at.markdown)


def test_page_opens_with_a_helpful_empty_state():
    at = fresh()
    assert "No report triaged yet" in html_of(at) and len(at.tabs) == 5


def test_triaging_a_case_shows_tag_evidence_and_decisions():
    at = triage(fresh(), "02")
    h = html_of(at)
    assert 'class="tag sev-SEV2"' in h and "DEP-55" in h and "Waiting for your decision" in h and "Plan" in h
    assert len([b for b in at.button if b.label == "Approve this action"]) == 2


def test_clicking_approve_without_typing_does_nothing(tmp_path):
    at = triage(fresh(), "02")
    at.button[0].click().run()
    assert not at.exception and any("Type the word approve" in e.value for e in at.error)
    assert not (tmp_path / "o" / "pages.jsonl").exists() and not (tmp_path / "o" / "rollback_proposals.jsonl").exists()


def test_a_message_is_shown_once_then_cleared():
    at = triage(fresh(), "02")
    at.button[0].click().run()
    assert any("Type the word approve" in e.value for e in at.error)
    at.run()
    assert not at.error


def test_typing_approve_then_clicking_runs_exactly_that_action(tmp_path):
    at = triage(fresh(), "02")
    run_id = at.session_state["out"].run_id
    keys = [t.key for t in at.text_input if t.key.startswith("typed-")]
    at.text_input(key=keys[0]).set_value("approve").run()
    at.button(key=keys[0].replace("typed-", "ok-")).click().run()
    assert not at.exception
    out = at.session_state["out"]
    statuses = sorted(c.status for c in out.calls if c.impact == "high_impact")
    assert statuses == ["executed", "pending_approval"]
    assert any(tmp_path.joinpath("o", f).exists() for f in ("pages.jsonl", "rollback_proposals.jsonl"))
    steps = [json.loads(l)["step"] for l in (tmp_path / "t" / f"{run_id}.jsonl").read_text().splitlines()]
    assert steps[-2:] == ["approval", "tool_result"]


def test_deny_button_denies_and_runs_nothing(tmp_path):
    at = triage(fresh(), "01")
    key = next(b.key for b in at.button if b.key.startswith("no-"))
    at.button(key=key).click().run()
    assert [c.status for c in at.session_state["out"].calls if c.impact == "high_impact"] == ["denied"]
    assert not (tmp_path / "o" / "escalations.jsonl").exists()


@pytest.mark.parametrize("num", [c.num for c in list_cases()])
def test_every_sample_case_renders_without_error(num):
    at = triage(fresh(), num)
    assert 'class="tag sev-' in html_of(at)


def test_failure_simulation_from_the_sidebar():
    at = triage(fresh(), "07", fault="downplay")
    assert "The safety rules changed this result" in html_of(at) and "SEV2" in html_of(at)


def test_own_report_validation_and_run():
    at = fresh()
    at.radio(key="start").set_value("My own report").run()
    at.button(key="go").click().run()
    assert any("title or a description" in e.value for e in at.error)
    at.text_input(key="own_title").set_value("API key visible in logs")
    at.selectbox(key="own_service").set_value("payments-api")
    at.button(key="go").click().run()
    assert not at.exception and "Security or privacy incident" in html_of(at)


def test_hostile_report_text_does_not_reach_the_page_as_html():
    at = fresh()
    at.radio(key="start").set_value("My own report").run()
    at.text_input(key="own_title").set_value("<script>alert(1)</script> payments down")
    at.text_area(key="own_desc").set_value("<img src=x onerror=alert(2)>")
    at.button(key="go").click().run()
    assert not at.exception
    h = html_of(at)
    assert "<script>alert(1)" not in h and "<img src=x" not in h


def test_live_mode_without_a_key_shows_a_plain_message():
    at = triage(fresh(), "02", mode="live")
    assert any("GEMINI_API_KEY" in e.value for e in at.error)


def test_trace_tab_lists_the_run_and_its_steps():
    at = triage(fresh(), "02")
    assert at.selectbox(key="trace_run").value == at.session_state["out"].run_id
    labels = [e.label for e in at.expander]
    assert any("Report received" in l for l in labels) and any("Safety rules applied" in l for l in labels)


def test_evaluation_tab_runs_and_reports_all_green():
    at = fresh()
    at.button(key="run_eval").click().run()
    assert not at.exception
    m = {x.label: x.value for x in at.metric}
    assert m["Cases passed"] == "12 of 12" and m["Safety-critical"] == "6 of 6" and m["With a misbehaving model"] == "24 of 24"
    assert not at.error


def test_records_tab_shows_tickets_after_a_run():
    at = triage(fresh(), "04")
    assert "Create a ticket (1)" in html_of(at)
