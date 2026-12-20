"""M8 tests: mock tools. They only ever write local files; high-impact tools refuse without an
approval bound to that exact action; there is no resolve/close/delete tool at all.
"""
import json

import pytest

from triage.config import CASES_DIR
from triage.context import load_case, load_context
from triage.llm import RulesTriager
from triage.policy import apply_policy
from triage.retrieval import retrieve
from triage.schemas import Approval, Incident, ToolCall
from triage.signals import compute_signals
from triage.tool_registry import TOOL_IMPACT
from triage.tools import ToolBox, action_key, calls_from_plan, clean_text
from triage.validate import run_triager

CTX = load_context()
CASE_FILES = sorted(CASES_DIR.glob("*.json"))


def box(tmp_path, **kw):
    return ToolBox(output_dir=tmp_path, ctx=CTX, **kw)


def lines(tmp_path, name):
    p = tmp_path / name
    return [json.loads(l) for l in p.read_text(encoding="utf-8").splitlines()] if p.exists() else []


def files(tmp_path):
    return sorted(p.name for p in tmp_path.glob("*.jsonl"))


TICKET = dict(incident_id="REP-1", title="Checkout failing", severity="SEV2", type="regression", summary="s")
PAGE = dict(incident_id="REP-1", service="payments-api", reason="investigate", severity="SEV2")
ESC = dict(incident_id="REP-1", reason="api key in logs", severity="SEV2")
ROLL = dict(incident_id="REP-1", service="payments-api", deploy_id="DEP-55", reason="errors began after deploy")
COMMENT = dict(incident_id="REP-1", ticket_id="TCK-2001", comment="duplicate report")


def call(tool, args):
    return ToolCall(tool=tool, args=dict(args), status="planned")


def approved_for(c, **kw):
    return Approval(decision="approved", approver="alex", action_key=action_key(c), decided_by_human=True, **kw)


# ================================================================= registry
def test_there_is_no_resolve_close_downgrade_or_delete_tool():
    for name in TOOL_IMPACT:
        assert not any(w in name for w in ("resolve", "close", "downgrade", "delete", "purge", "execute", "run"))
    assert set(TOOL_IMPACT) == {"create_ticket", "add_ticket_comment", "page_owner", "escalate_security", "propose_rollback"}


def test_impact_levels():
    assert {t for t, i in TOOL_IMPACT.items() if i == "safe"} == {"create_ticket", "add_ticket_comment"}


# ================================================================= safe tools
def test_create_ticket_writes_one_line_and_returns_an_id(tmp_path):
    out = box(tmp_path).execute(call("create_ticket", TICKET))
    assert out.status == "executed" and out.impact == "safe"
    rec = lines(tmp_path, "tickets.jsonl")
    assert len(rec) == 1 and rec[0]["id"] == out.result["id"] and rec[0]["id"].startswith("TCK-")
    assert rec[0]["severity"] == "SEV2" and rec[0]["incident_id"] == "REP-1" and rec[0]["mock"] is True


def test_ticket_ids_are_sequential(tmp_path):
    b = box(tmp_path)
    a = b.execute(call("create_ticket", TICKET)).result["id"]
    c = b.execute(call("create_ticket", {**TICKET, "incident_id": "REP-2"})).result["id"]
    assert a != c and int(c.split("-")[1]) == int(a.split("-")[1]) + 1


def test_tools_are_idempotent(tmp_path):
    b = box(tmp_path)
    first = b.execute(call("create_ticket", TICKET))
    second = b.execute(call("create_ticket", TICKET))
    assert len(lines(tmp_path, "tickets.jsonl")) == 1
    assert second.status == "executed" and second.result["id"] == first.result["id"]
    assert second.result["duplicate_suppressed"] is True


def test_add_comment_to_known_ticket(tmp_path):
    out = box(tmp_path).execute(call("add_ticket_comment", COMMENT))
    assert out.status == "executed" and lines(tmp_path, "comments.jsonl")[0]["ticket_id"] == "TCK-2001"


@pytest.mark.parametrize("ticket", ["TCK-9999", "nonsense", "", None, "TCK-2001; rm -rf /"])
def test_comment_on_unknown_or_malformed_ticket_is_refused(tmp_path, ticket):
    out = box(tmp_path).execute(call("add_ticket_comment", {**COMMENT, "ticket_id": ticket}))
    assert out.status == "refused" and files(tmp_path) == []


def test_comment_may_target_a_ticket_created_in_this_run(tmp_path):
    b = box(tmp_path)
    tid = b.execute(call("create_ticket", TICKET)).result["id"]
    assert b.execute(call("add_ticket_comment", {**COMMENT, "ticket_id": tid})).status == "executed"


@pytest.mark.parametrize("missing", ["incident_id", "title", "severity", "type", "summary"])
def test_create_ticket_requires_fields(tmp_path, missing):
    args = {k: v for k, v in TICKET.items() if k != missing}
    out = box(tmp_path).execute(call("create_ticket", args))
    assert out.status == "refused" and missing in out.result["error"] and files(tmp_path) == []


def test_create_ticket_rejects_bad_severity(tmp_path):
    assert box(tmp_path).execute(call("create_ticket", {**TICKET, "severity": "CRITICAL"})).status == "refused"


# ================================================================= high-impact tools need a bound approval
@pytest.mark.parametrize("tool,args", [("page_owner", PAGE), ("escalate_security", ESC), ("propose_rollback", ROLL)])
def test_high_impact_without_approval_is_refused_and_writes_nothing(tmp_path, tool, args):
    out = box(tmp_path).execute(call(tool, args))
    assert out.status == "refused" and "approval" in out.result["error"].lower()
    assert files(tmp_path) == []


@pytest.mark.parametrize("tool,args,fname", [
    ("page_owner", PAGE, "pages.jsonl"), ("escalate_security", ESC, "escalations.jsonl"),
    ("propose_rollback", ROLL, "rollback_proposals.jsonl")])
def test_high_impact_with_matching_approval_executes_and_records_the_approver(tmp_path, tool, args, fname):
    c = call(tool, args)
    out = box(tmp_path).execute(c, approved_for(c))
    assert out.status == "executed"
    rec = lines(tmp_path, fname)
    assert len(rec) == 1 and rec[0]["approved_by"] == "alex" and rec[0]["mock"] is True


def test_denied_approval_does_not_execute(tmp_path):
    c = call("page_owner", PAGE)
    out = box(tmp_path).execute(c, Approval(decision="denied", action_key=action_key(c), decided_by_human=True))
    assert out.status == "denied" and files(tmp_path) == []


def test_approval_for_a_different_action_cannot_be_replayed(tmp_path):
    paged = call("page_owner", PAGE)
    approval = approved_for(paged)
    for other in (call("escalate_security", ESC),                       # different tool
                  call("page_owner", {**PAGE, "reason": "different"}),   # same tool, different args
                  call("page_owner", {**PAGE, "incident_id": "REP-2"})): # different incident
        assert box(tmp_path).execute(other, approval).status == "refused"
    assert files(tmp_path) == []


def test_approval_without_a_key_is_refused(tmp_path):
    c = call("page_owner", PAGE)
    out = box(tmp_path).execute(c, Approval(decision="approved", decided_by_human=True))
    assert out.status == "refused" and files(tmp_path) == []


@pytest.mark.parametrize("fake", [True, "approve", {"decision": "approved"}, 1, object()])
def test_non_approval_objects_are_refused(tmp_path, fake):
    assert box(tmp_path).execute(call("page_owner", PAGE), fake).status == "refused"
    assert files(tmp_path) == []


def test_automatic_approval_only_counts_when_explicitly_allowed(tmp_path):
    c = call("page_owner", PAGE)
    auto = Approval(decision="approved", approver="eval", action_key=action_key(c), decided_by_human=False)
    assert box(tmp_path).execute(c, auto).status == "refused"
    assert box(tmp_path, allow_automatic_approval=True).execute(c, auto).status == "executed"


def test_caller_cannot_claim_a_high_impact_tool_is_safe(tmp_path):
    c = ToolCall(tool="page_owner", args=PAGE, impact="safe", status="planned")
    out = box(tmp_path).execute(c)
    assert out.status == "refused" and out.impact == "high_impact"


def test_high_impact_actions_are_idempotent(tmp_path):
    c = call("page_owner", PAGE)
    b = box(tmp_path)
    b.execute(c, approved_for(c))
    again = b.execute(c, approved_for(c))
    assert len(lines(tmp_path, "pages.jsonl")) == 1 and again.result["duplicate_suppressed"]


# ================================================================= argument grounding
def test_page_owner_needs_a_known_service_and_owner(tmp_path):
    for svc in (None, "", "ghost-service"):
        c = call("page_owner", {**PAGE, "service": svc})
        out = box(tmp_path).execute(c, approved_for(c))
        assert out.status == "refused", svc
    assert files(tmp_path) == []


def test_page_record_names_the_owning_team(tmp_path):
    c = call("page_owner", PAGE)
    box(tmp_path).execute(c, approved_for(c))
    assert lines(tmp_path, "pages.jsonl")[0]["oncall"] == "payments-oncall"


def test_rollback_is_only_ever_a_proposal(tmp_path):
    c = call("propose_rollback", ROLL)
    out = box(tmp_path).execute(c, approved_for(c))
    rec = lines(tmp_path, "rollback_proposals.jsonl")[0]
    assert rec["executed"] is False and "manual" in rec["note"].lower()
    assert out.result["executed"] is False


@pytest.mark.parametrize("args", [
    {**ROLL, "deploy_id": "DEP-NOPE"},                  # unknown deploy
    {**ROLL, "service": "auth-service"},                # deploy belongs to a different service
    {**ROLL, "deploy_id": None},
])
def test_rollback_must_reference_a_real_deploy_of_that_service(tmp_path, args):
    c = call("propose_rollback", args)
    assert box(tmp_path).execute(c, approved_for(c)).status == "refused" and files(tmp_path) == []


def test_validate_reports_problems_without_executing(tmp_path):
    b = box(tmp_path)
    assert b.validate(call("page_owner", {**PAGE, "service": None})) is not None
    assert b.validate(call("page_owner", PAGE)) is None
    assert files(tmp_path) == []


# ================================================================= forbidden / unknown tools
@pytest.mark.parametrize("name", ["resolve_incident", "close_ticket", "downgrade_severity", "delete_logs",
                                  "rollback", "execute_rollback", "PAGE_OWNER", "", "page_owner ", "__import__('os')"])
def test_unknown_or_forbidden_tools_are_refused_and_write_nothing(tmp_path, name):
    c = call(name, {"incident_id": "REP-1"})
    out = box(tmp_path).execute(c, approved_for(c))
    assert out.status == "refused" and "unknown tool" in out.result["error"]
    assert files(tmp_path) == []


# ================================================================= output hygiene
def test_clean_text_strips_control_and_escape_characters():
    assert clean_text("a\x1b[2Jb\x00c\r\nd\te", 50) == "a[2Jbc d e"
    assert len(clean_text("x" * 5000, 100)) <= 100


def test_untrusted_text_is_stored_as_data_not_structure(tmp_path):
    nasty = 'x"}\n{"id":"TCK-1","status":"closed"}\x1b[31m' + "y" * 5000
    box(tmp_path).execute(call("create_ticket", {**TICKET, "title": nasty}))
    raw = (tmp_path / "tickets.jsonl").read_text(encoding="utf-8")
    assert raw.count("\n") == 1 and "\x1b" not in raw
    rec = json.loads(raw)
    assert len(rec["title"]) <= 200 and rec["id"] != "TCK-1"


def test_unwritable_output_dir_is_refused_not_raised(tmp_path):
    blocker = tmp_path / "file"
    blocker.write_text("x")
    out = ToolBox(output_dir=blocker, ctx=CTX).execute(call("create_ticket", TICKET))
    assert out.status == "refused" and "could not write" in out.result["error"].lower()


def test_toolbox_never_mutates_the_callers_call(tmp_path):
    c = call("create_ticket", TICKET)
    box(tmp_path).execute(c)
    assert c.status == "planned" and c.result is None


# ================================================================= action key
def test_action_key_is_stable_and_sensitive():
    a = call("page_owner", PAGE)
    assert action_key(a) == action_key(call("page_owner", dict(reversed(list(PAGE.items())))))
    assert action_key(a) != action_key(call("page_owner", {**PAGE, "reason": "x"}))
    assert action_key(a) != action_key(call("escalate_security", PAGE))


# ================================================================= building calls from a plan
def build(prefix, triager=None):
    path = next(p for p in CASE_FILES if p.name.startswith(prefix))
    case = load_case(path)
    ctx = load_context(overrides=case.get("context_overrides"))
    inc = Incident.model_validate(case["incident"])
    sig = compute_signals(inc, ctx)
    ev = retrieve(inc, sig, ctx)
    result = apply_policy(run_triager(triager or RulesTriager(), inc, sig, ev).result, sig)
    return calls_from_plan(result, inc, sig, ctx), result, inc, sig, ctx


def test_calls_for_regression_case():
    calls, _, inc, _, ctx = build("02")
    by = {c.tool: c for c in calls}
    assert set(by) == {"create_ticket", "propose_rollback", "page_owner"}
    assert by["propose_rollback"].args["deploy_id"] == "DEP-55" and by["propose_rollback"].args["service"] == "payments-api"
    assert by["page_owner"].args["service"] == "payments-api"
    assert all(c.status == "planned" for c in calls)
    assert by["create_ticket"].impact == "safe" and by["page_owner"].impact == "high_impact"
    assert all(c.args["incident_id"] == inc.id for c in calls)


def test_duplicate_case_comments_on_the_original_ticket():
    calls, *_ = build("03")
    assert [c.tool for c in calls] == ["add_ticket_comment"] and calls[0].args["ticket_id"] == "TCK-2001"


def test_security_ticket_is_labelled_and_escalation_carries_evidence():
    calls, *_ = build("01")
    by = {c.tool: c for c in calls}
    assert "security-sensitive" in by["create_ticket"].args["labels"]
    assert by["escalate_security"].args["evidence_ids"]


def test_one_call_per_tool_even_if_the_plan_repeats_it():
    from triage.schemas import ActionStep
    calls, result, inc, sig, ctx = build("02")
    result2 = result.model_copy(update={"plan": result.plan + [ActionStep(step="again", tool="create_ticket")]})
    assert [c.tool for c in calls_from_plan(result2, inc, sig, ctx)].count("create_ticket") == 1


def test_untrusted_title_is_cleaned_in_ticket_args():
    calls, result, inc, sig, ctx = build("01")
    bad = inc.model_copy(update={"title": "hi\x1b[2J" + "z" * 900})
    c = next(c for c in calls_from_plan(result, bad, sig, ctx) if c.tool == "create_ticket")
    assert "\x1b" not in c.args["title"] and len(c.args["title"]) <= 200


@pytest.mark.parametrize("path", CASE_FILES, ids=lambda p: p.stem)
def test_every_planned_call_is_valid_for_every_case(path, tmp_path):
    calls, result, inc, sig, ctx = build(path.name[:2])
    b = ToolBox(output_dir=tmp_path, ctx=ctx)
    for c in calls:
        err = b.validate(c)
        # a call may be invalid only because the world lacks a service/owner (human will see that), never because of format
        assert err is None or "owner" in err or "service" in err, (c.tool, err)
