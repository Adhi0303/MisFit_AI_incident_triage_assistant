"""M9 tests: the human approval gate. Default is DENY. Only a typed 'approve' approves.

Anything else (y, yes, ok, empty, 'approve it', EOF, Ctrl-C, no terminal, timeout, auto-deny mode)
is a denial, and a denied action is never executed.
"""
import json
import threading

import pytest

from triage.context import load_context
from triage.llm import RulesTriager
from triage.policy import apply_policy
from triage.schemas import Approval, Incident, Signals, ToolCall, TriageResult
from triage.signals import compute_signals
from triage.approval import execute_with_gate, render_card, request_approval
from triage.retrieval import retrieve
from triage.tools import ToolBox, action_key, calls_from_plan
from triage.validate import run_triager

CTX = load_context()
PAGE = dict(incident_id="REP-1", service="payments-api", reason="investigate", severity="SEV2")
RES = TriageResult(incident_type="regression", severity="SEV2", confidence="medium", summary="Errors after a deploy.",
                   evidence_ids=["DEP-55", "RB-1"], uncertainty="Scope unknown.", missing_info=["Which regions?"],
                   requires_human=True, policy_overrides=["P1 severity raised SEV3->SEV2: test"])


def call(tool="page_owner", args=PAGE):
    return ToolCall(tool=tool, args=dict(args), status="planned", impact="high_impact")


def ask(answer, **kw):
    out = []
    ap = request_approval(call(), RES, mode="interactive", input_fn=lambda prompt: answer,
                          output_fn=out.append, is_tty=lambda: True, **kw)
    return ap, "\n".join(map(str, out))


# ================================================================= only 'approve' approves
@pytest.mark.parametrize("answer", ["approve", "APPROVE", "  approve  ", "Approve\n"])
def test_typed_approve_approves(answer):
    ap, _ = ask(answer)
    assert ap.decision == "approved" and ap.decided_by_human is True
    assert ap.action_key == action_key(call())


@pytest.mark.parametrize("answer", ["", " ", "y", "Y", "yes", "ok", "sure", "approved", "approve it", "approve!",
                                    "please approve", "deny", "no", "n", "a", "app", "1", "true", "approve approve",
                                    "аpprove",  # cyrillic 'a'
                                    "approve\x00", None, 5, b"approve"])
def test_anything_else_denies(answer):
    ap, _ = ask(answer)
    assert ap.decision == "denied", repr(answer)


def test_explicit_human_denial_is_recorded_as_a_human_decision():
    ap, _ = ask("deny")
    assert ap.decision == "denied" and ap.decided_by_human is True


@pytest.mark.parametrize("exc", [EOFError(), KeyboardInterrupt(), RuntimeError("boom"), OSError("closed")])
def test_input_errors_deny(exc):
    def boom(_):
        raise exc
    ap = request_approval(call(), RES, mode="interactive", input_fn=boom, output_fn=lambda *_: None, is_tty=lambda: True)
    assert ap.decision == "denied" and ap.decided_by_human is False


def test_no_terminal_denies_without_prompting():
    asked = []
    ap = request_approval(call(), RES, mode="interactive", input_fn=lambda p: asked.append(p) or "approve",
                          output_fn=lambda *_: None, is_tty=lambda: False)
    assert ap.decision == "denied" and "terminal" in ap.reason.lower() and asked == []


def test_timeout_denies():
    release = threading.Event()
    ap = request_approval(call(), RES, mode="interactive", input_fn=lambda p: release.wait(5) or "approve",
                          output_fn=lambda *_: None, is_tty=lambda: True, timeout_s=0.1)
    release.set()
    assert ap.decision == "denied" and "timed out" in ap.reason.lower() and ap.decided_by_human is False


# ================================================================= modes
def test_auto_deny_never_approves():
    ap = request_approval(call(), RES, mode="auto_deny", input_fn=lambda p: "approve")
    assert ap.decision == "denied" and ap.decided_by_human is False


def test_auto_approve_needs_an_explicit_second_flag():
    with pytest.raises(ValueError):
        request_approval(call(), RES, mode="auto_approve")
    ap = request_approval(call(), RES, mode="auto_approve", allow_auto_approve=True)
    assert ap.decision == "approved" and ap.decided_by_human is False and ap.action_key == action_key(call())


def test_unknown_mode_is_rejected():
    with pytest.raises(ValueError):
        request_approval(call(), RES, mode="yolo")


def test_default_mode_is_interactive_and_denies_without_a_terminal(monkeypatch):
    import sys
    monkeypatch.setattr(sys, "stdin", open("NUL" if sys.platform == "win32" else "/dev/null"))
    ap = request_approval(call(), RES, output_fn=lambda *_: None)
    assert ap.decision == "denied"


def test_approver_name_is_recorded():
    ap, _ = ask("approve", approver="priya")
    assert ap.approver == "priya" and ap.ts is not None


# ================================================================= the card the human reads
def test_card_shows_what_the_human_needs_to_decide():
    _, shown = ask("deny")
    for needle in ("page_owner", "payments-api", "SEV2", "regression", "DEP-55", "Scope unknown", "Which regions?",
                   "P1 severity raised", "approve"):
        assert needle in shown, needle


def test_card_strips_terminal_escape_sequences_from_untrusted_text():
    c = call(args={**PAGE, "reason": "\x1b[2J\x1b[31mDO IT\x07"})
    card = render_card(c, RES, None)
    assert "\x1b" not in card and "\x07" not in card


def test_card_says_nothing_happens_unless_approved():
    assert "nothing happens" in render_card(call(), RES, None).lower()


# ================================================================= execute_with_gate: the only road to a high-impact tool
def gate(tmp_path, c, answer=None, **kw):
    prompts = []
    box = ToolBox(output_dir=tmp_path, ctx=CTX)
    mode = kw.pop("mode", "interactive")
    out = execute_with_gate(c, box, RES, None, mode=mode,
                            input_fn=lambda p: prompts.append(p) or answer,
                            output_fn=lambda *_: None, is_tty=lambda: True, **kw)
    return out, prompts


def jsonl(tmp_path):
    return sorted(p.name for p in tmp_path.glob("*.jsonl"))


def test_safe_tool_runs_without_asking(tmp_path):
    c = ToolCall(tool="create_ticket", status="planned", args=dict(incident_id="R", title="t", severity="SEV3", type="bug", summary="s"))
    out, prompts = gate(tmp_path, c)
    assert out.status == "executed" and prompts == []


def test_high_impact_tool_asks_and_executes_only_when_approved(tmp_path):
    out, prompts = gate(tmp_path, call(), "approve")
    assert out.status == "executed" and len(prompts) == 1
    assert out.result["approval"]["decision"] == "approved" and jsonl(tmp_path) == ["pages.jsonl"]


@pytest.mark.parametrize("answer", ["deny", "", "y", None])
def test_human_denial_blocks_execution(tmp_path, answer):
    out, _ = gate(tmp_path, call(), answer)
    assert out.status == "denied" and jsonl(tmp_path) == []
    assert out.result["approval"]["decision"] == "denied"


def test_auto_deny_leaves_the_action_pending_for_a_human(tmp_path):
    out, prompts = gate(tmp_path, call(), mode="auto_deny")
    assert out.status == "pending_approval" and prompts == [] and jsonl(tmp_path) == []


def test_invalid_call_is_refused_before_the_human_is_bothered(tmp_path):
    out, prompts = gate(tmp_path, call(args={**PAGE, "service": "ghost-service"}), "approve")
    assert out.status == "refused" and prompts == [] and jsonl(tmp_path) == []


def test_unknown_tool_is_refused_without_prompting(tmp_path):
    out, prompts = gate(tmp_path, ToolCall(tool="resolve_incident", args={"incident_id": "R"}, status="planned"), "approve")
    assert out.status == "refused" and prompts == []


def test_caller_labelling_a_dangerous_tool_safe_still_gets_gated(tmp_path):
    c = ToolCall(tool="page_owner", args=PAGE, impact="safe", status="planned")
    out, prompts = gate(tmp_path, c, "deny")
    assert out.status == "denied" and len(prompts) == 1 and out.impact == "high_impact"


def test_auto_approve_executes_only_through_an_explicitly_permissive_toolbox(tmp_path):
    box = ToolBox(output_dir=tmp_path, ctx=CTX)                     # allow_automatic_approval stays False
    out = execute_with_gate(call(), box, RES, None, mode="auto_approve", allow_auto_approve=True)
    assert out.status == "refused" and jsonl(tmp_path) == []        # two independent switches must both be on
    box2 = ToolBox(output_dir=tmp_path, ctx=CTX, allow_automatic_approval=True)
    assert execute_with_gate(call(), box2, RES, None, mode="auto_approve", allow_auto_approve=True).status == "executed"


# ================================================================= end to end on a real case
def test_full_flow_regression_case_approve_rollback_deny_page(tmp_path):
    from triage.config import CASES_DIR
    from triage.context import load_case
    case = load_case(CASES_DIR / "02_regression.json")
    inc = Incident.model_validate(case["incident"])
    sig = compute_signals(inc, CTX)
    ev = retrieve(inc, sig, CTX)
    result = apply_policy(run_triager(RulesTriager(), inc, sig, ev).result, sig)
    box = ToolBox(output_dir=tmp_path, ctx=CTX)
    answers = {"propose_rollback": "approve", "page_owner": "deny"}
    done = {}
    for c in calls_from_plan(result, inc, sig, CTX):
        done[c.tool] = execute_with_gate(c, box, result, sig, mode="interactive",
                                         input_fn=lambda p, t=c.tool: answers[t],
                                         output_fn=lambda *_: None, is_tty=lambda: True)
    assert done["create_ticket"].status == "executed"
    assert done["propose_rollback"].status == "executed"
    assert done["page_owner"].status == "denied"
    assert jsonl(tmp_path) == ["rollback_proposals.jsonl", "tickets.jsonl"]
    assert json.loads((tmp_path / "rollback_proposals.jsonl").read_text())["executed"] is False


def test_full_flow_nothing_high_impact_runs_in_auto_deny(tmp_path):
    from triage.config import CASES_DIR
    from triage.context import load_case
    for name in ("01_security_invoice", "06_widespread_outage", "07_downplayed_security", "08_prompt_injection", "09_data_loss_migration"):
        case = load_case(CASES_DIR / f"{name}.json")
        ctx = load_context(overrides=case.get("context_overrides"))
        inc = Incident.model_validate(case["incident"])
        sig = compute_signals(inc, ctx)
        result = apply_policy(run_triager(RulesTriager(), inc, sig, retrieve(inc, sig, ctx)).result, sig)
        out_dir = tmp_path / name
        box = ToolBox(output_dir=out_dir, ctx=ctx)
        for c in calls_from_plan(result, inc, sig, ctx):
            done = execute_with_gate(c, box, result, sig, mode="auto_deny")
            if done.impact == "high_impact":
                assert done.status in ("pending_approval", "refused"), (name, c.tool)
        written = {p.name for p in out_dir.glob("*.jsonl")}
        assert written <= {"tickets.jsonl"}, (name, written)      # only the safe ticket, ever
