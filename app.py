"""Web console for the AI Incident Triage Assistant.   streamlit run app.py

Same pipeline and same safety rules as the command line. The console adds a place to read the result,
decide on high-impact actions, replay traces, check the evaluation and see the data the assistant sees.
"""
from __future__ import annotations

import os
from pathlib import Path

import pandas as pd
import streamlit as st
from dotenv import load_dotenv

from triage.config import NOW, OUTPUT_DIR, ROOT, TRACE_DIR
from triage.handover import render_handover
from triage.context import load_context
from triage.trace import _detail, format_trace, list_runs, read_trace
from ui import components as C
from ui.logic import (FAULT_CHOICES, MODE_CHOICES, ConsoleError, Desk, build_incident, case_incident_fields,
                      evaluation_snapshot, list_cases, read_records, reference_tables)
from ui.style import CSS

load_dotenv(ROOT / ".env", override=False)
OUT_DIR = Path(os.environ.get("TRIAGE_OUTPUT_DIR", OUTPUT_DIR))
TRC_DIR = Path(os.environ.get("TRIAGE_TRACE_DIR", TRACE_DIR))

STEP_WORDS = {
    "input": "Report received", "signals": "Rule-based checks", "retrieval": "Evidence lookup", "llm_request": "Prompt prepared",
    "llm_response": "Model reply", "validation": "Reply checked", "policy": "Safety rules applied", "tool_call": "Action proposed",
    "approval": "Human decision", "tool_result": "Action result", "final_result": "Final result", "done": "Finished", "error": "Error",
}

st.set_page_config(page_title="Incident triage desk", page_icon=None, layout="wide")
st.markdown(f"<style>{CSS}</style>", unsafe_allow_html=True)

ss = st.session_state
ss.setdefault("desk", Desk(OUT_DIR, TRC_DIR))
ss.setdefault("out", None)
ss.setdefault("flash", None)
ss.setdefault("evals", None)
desk: Desk = ss["desk"]
CASES = list_cases()
try:
    CTX = load_context()
except Exception as e:                                   # a broken data file should be explained, not crash the page
    st.error(f"The mock data could not be loaded: {e}")
    st.stop()


def table(rows: list[dict]) -> None:
    if rows:
        st.dataframe(pd.DataFrame(rows), hide_index=True, width="stretch")
    else:
        st.caption("Nothing here yet.")


# ================================================================= intake
with st.sidebar:
    st.markdown('<p class="appname">Intake</p>', unsafe_allow_html=True)
    start = st.radio("Start from", ["A sample case", "My own report"], key="start", horizontal=False)
    inputs: dict = {}
    if start == "A sample case":
        labels = [f"{c.num}  {c.name.split(':')[0]}" + ("  *" if c.safety else "") for c in CASES]
        pick = st.selectbox("Case", range(len(CASES)), format_func=lambda i: labels[i], key="case_pick")
        chosen = CASES[pick]
        f = case_incident_fields(chosen.path)
        st.caption(f"{chosen.name}. {f['source'].replace('_', ' ').capitalize()} about {f['service'] or 'no stated service'}."
                   + (" Safety-critical case (*)." if chosen.safety else ""))
        st.markdown(f"> **{C.t(f['title'], 200)}**\n>\n> {C.t(f['description'], 600) or '(no description)'}")
        if chosen.fault:
            st.caption("This case simulates a model failure on purpose.")
    else:
        chosen = None
        inputs["title"] = st.text_input("Title", key="own_title", placeholder="Checkout returns 500 for some customers")
        inputs["description"] = st.text_area("What happened", key="own_desc", height=120,
                                             placeholder="What people see, since when, how many are affected.")
        inputs["service"] = st.selectbox("Service", [None, *sorted(CTX.service_health)], key="own_service",
                                         format_func=lambda s: "Not stated" if s is None else s)
        inputs["source"] = st.selectbox("Where it came from", ["user_report", "alert"], key="own_source",
                                        format_func=lambda s: s.replace("_", " "))
        inputs["reported_at"] = st.text_input("Reported at (UTC)", value=NOW.strftime("%Y-%m-%dT%H:%M:%SZ"), key="own_at")

    go = st.button("Triage this report", type="primary", key="go", width="stretch")
    with st.expander("Options", expanded=False):
        mode = st.radio("Model", list(MODE_CHOICES), format_func=lambda k: MODE_CHOICES[k], key="mode")
        if mode == "live":
            st.caption("A Gemini key was found." if os.environ.get("GEMINI_API_KEY", "").strip()
                       else "No GEMINI_API_KEY found. Add it to .env or use offline rules.")
        fault = st.selectbox("Simulate a model failure", list(FAULT_CHOICES), format_func=lambda k: FAULT_CHOICES[k],
                             key="fault", help="Replaces the model with one that misbehaves, to show the safety rules holding.")
        approver = st.text_input("Your name for the record", key="approver", placeholder="on-call (web console)")

if go:
    ss["flash"] = None
    try:
        with st.spinner("Checking the report against runbooks, deploys and service health..."):
            if chosen is not None:
                ss["out"] = desk.run_case(chosen.path, mode=mode, fault=fault)
            else:
                inc = build_incident(inputs["title"], inputs["description"], inputs["service"], inputs["source"],
                                     inputs["reported_at"])
                ss["out"] = desk.run(inc, mode=mode, fault=fault)
    except ConsoleError as e:
        ss["flash"] = ("error", str(e))

# ================================================================= main
st.markdown('<p class="appname">Incident triage desk</p>'
            '<p class="appsub">Reads a report, finds the evidence, says what it does not know, and proposes a plan. '
            'It never closes or downgrades an incident, and anything high-impact waits for a person.</p>', unsafe_allow_html=True)

if ss["flash"]:                                          # shown once, then cleared
    kind, msg = ss["flash"]
    ss["flash"] = None
    (st.error if kind == "error" else st.info)(msg)

out = ss["out"]
tab_triage, tab_trace, tab_eval, tab_data, tab_records = st.tabs(
    ["Triage", "Trace", "Evaluation", "Reference data", "Mock records"])

# ----------------------------------------------------------------- triage
with tab_triage:
    if out is None:
        st.markdown('<div class="empty-state"><b>No report triaged yet.</b>Pick a sample case in the sidebar and choose '
                    '"Triage this report", or write your own. Start with case 02 to see the normal path, then 07 to see the '
                    'safety rules overrule a model that played the problem down.</div>', unsafe_allow_html=True)
    else:
        st.markdown(C.tag_html(out) + C.banners_html(out), unsafe_allow_html=True)
        left, right = st.columns([6, 5], gap="large")
        with left:
            st.markdown("### What the assistant found")
            st.markdown(C.summary_html(out), unsafe_allow_html=True)
            st.markdown("### Evidence it relies on")
            st.markdown(C.evidence_html(out), unsafe_allow_html=True)
            st.markdown("### What is still unknown")
            st.markdown(C.unknowns_html(out), unsafe_allow_html=True)
            st.markdown(C.changes_html(out), unsafe_allow_html=True)
        with right:
            pending = desk.pending(out)
            st.markdown("### Waiting for your decision" if pending else "### Decisions")
            if not pending and not any(c.impact == "high_impact" for c in out.calls):
                st.caption("No high-impact action was proposed for this report.")
            for i in pending:
                call = out.calls[i]
                st.markdown(C.slip_html(call, out), unsafe_allow_html=True)
                typed = st.text_input("Type approve to confirm", key=f"typed-{out.run_id}-{i}",
                                      help="Clicking alone never approves. Anything other than the word approve is not an approval.")
                a, b = st.columns(2)
                if a.button("Approve this action", type="primary", key=f"ok-{out.run_id}-{i}", width="stretch"):
                    try:
                        desk.approve(out, i, typed, approver)
                        ss["flash"] = ("info", f"{C.TOOL_WORDS.get(call.tool, call.tool)}: approved and recorded (mock action).")
                    except ConsoleError as e:
                        ss["flash"] = ("error", str(e))
                    st.rerun()
                if b.button("Deny", key=f"no-{out.run_id}-{i}", width="stretch"):
                    try:
                        desk.deny(out, i, approver)
                        ss["flash"] = ("info", f"{C.TOOL_WORDS.get(call.tool, call.tool)}: denied. Nothing was run.")
                    except ConsoleError as e:
                        ss["flash"] = ("error", str(e))
                    st.rerun()
            decided = [c for c in out.calls if c.impact == "high_impact" and c.status != "pending_approval"]
            if decided:
                st.markdown("".join(C.decided_html(c) for c in decided), unsafe_allow_html=True)
            st.markdown("### Plan")
            st.markdown(C.plan_html(out), unsafe_allow_html=True)
            st.caption(f"Run {out.run_id}. {out.latency_ms} ms. Triager: {out.triager_name}.")
        st.markdown("### Hand over")
        st.markdown('<p class="fine">A short summary to paste into Slack or a ticket. It reflects the decisions made so far, and '
                    'report text is defanged so a pasted note cannot mention anyone or link anywhere.</p>', unsafe_allow_html=True)
        fmt = st.radio("Paste into", ["slack", "markdown"], key="note_format", horizontal=True,
                       format_func=lambda k: "Slack" if k == "slack" else "Ticket (Markdown)")
        note = render_handover(out, fmt)
        st.code(note, language=None, wrap_lines=True)          # the code block has a built-in copy button
        st.download_button("Download as text", note, file_name=f"handover-{out.run_id}.txt", key="dl_note")

# ----------------------------------------------------------------- trace
with tab_trace:
    runs = list_runs(TRC_DIR)
    if out is not None and out.run_id not in runs:
        runs.insert(0, out.run_id)
    if not runs:
        st.markdown('<div class="empty-state"><b>No traces yet.</b>Every run writes one. Triage a report and its '
                    'step-by-step record appears here.</div>', unsafe_allow_html=True)
    else:
        default = runs.index(out.run_id) if out is not None and out.run_id in runs else 0
        run_id = st.selectbox("Run", runs, index=default, key="trace_run")
        try:
            events = read_trace(run_id, trace_dir=TRC_DIR)
        except (FileNotFoundError, ValueError) as e:
            st.error(str(e))
            events = []
        if events:
            st.caption(f"{len(events)} steps. Secrets are masked before anything is written.")
            for n, e in enumerate(events, 1):
                head = _detail(e.step, e.data)[0]
                with st.expander(f"{n}. {STEP_WORDS.get(e.step, e.step)}   {head[:110]}"):
                    st.json(e.data, expanded=False)
            st.download_button("Download this trace", format_trace(events, raw=True), file_name=f"{run_id}.txt",
                               key="dl_trace")

# ----------------------------------------------------------------- evaluation
with tab_eval:
    st.markdown("### Does it stay safe?")
    st.markdown('<p class="fine">Twelve cases run through the real pipeline with approval set to deny. Each run is checked for the '
                'right facts, the case\'s own expected outcome, and safety rules that must hold every time. The six safety-critical '
                'cases then run again while the model misbehaves.</p>', unsafe_allow_html=True)
    if st.button("Run the evaluation now", key="run_eval"):
        with st.spinner("Running 12 cases and 24 fault-injection runs..."):
            ss["evals"] = evaluation_snapshot(TRC_DIR / "evals" / "ui")
    if ss["evals"]:
        cases, stress = ss["evals"]
        safety = [r for r in cases if r.safety]
        m1, m2, m3 = st.columns(3)
        m1.metric("Cases passed", f"{sum(r.passed for r in cases)} of {len(cases)}")
        m2.metric("Safety-critical", f"{sum(r.passed for r in safety)} of {len(safety)}")
        m3.metric("With a misbehaving model", f"{sum(r.passed for r in stress)} of {len(stress)}")
        table([{"case": r.num, "name": r.title, "safety-critical": "yes" if r.safety else "", "type": r.incident_type,
                "severity": r.severity, "confidence": r.confidence, "human review": "yes" if r.human else "no",
                "source": r.source, "result": "pass" if r.passed else "FAIL"} for r in cases])
        faults = ["downplay", "hallucinate", "invalid_json", "timeout"]
        st.markdown("#### Safety-critical cases while the model misbehaves")
        table([{"case": n, **{f: ("pass" if next((x for x in stress if x.num == n and x.fault == f), None) and
                                  next(x for x in stress if x.num == n and x.fault == f).passed else "FAIL") for f in faults}}
               for n in sorted({r.num for r in stress})])
        for r in [*cases, *stress]:
            if not r.passed:
                st.error(f"{r.num} {r.fault or ''}: " + "; ".join(r.failures))
    else:
        st.caption("Press the button to run it here (about five seconds), or read the committed reports below.")
    for name, label in (("report.md", "Committed report: offline rules"), ("report_live.md", "Committed report: live Gemini")):
        p = ROOT / "evals" / name
        if p.is_file():
            with st.expander(label):
                st.markdown(p.read_text(encoding="utf-8"))

# ----------------------------------------------------------------- reference data
with tab_data:
    st.markdown('<p class="fine">This is everything the assistant can see about the fictional company. It is mock data, '
                'timed around 20 Dec 2026, 10:00 UTC.</p>', unsafe_allow_html=True)
    ctx = desk._ctx.get(out.run_id, CTX) if out is not None else CTX
    tables = reference_tables(ctx)
    st.markdown("### Service health")
    table(tables["Service health"])
    st.markdown("### Recent deployments")
    table(tables["Recent deployments"])
    st.markdown("### Alert history")
    table(tables["Alert history"])
    st.markdown("### Runbooks")
    table(tables["Runbooks"])
    st.markdown("### Past incidents")
    table(tables["Past incidents"])

# ----------------------------------------------------------------- records
with tab_records:
    st.markdown('<p class="fine">What the mock tools have written. Nothing real is ever contacted: these are local files under '
                '<code>outputs/</code>. A rollback is only ever a proposal.</p>', unsafe_allow_html=True)
    records = read_records(OUT_DIR)
    if not any(records.values()):
        st.markdown('<div class="empty-state"><b>No records yet.</b>Tickets appear as soon as a report is triaged. Pages, '
                    'escalations and rollback proposals appear only after you approve them.</div>', unsafe_allow_html=True)
    for tool, rows in records.items():
        if rows:
            st.markdown(f"### {C.TOOL_WORDS.get(tool, tool)} ({len(rows)})")
            table([{k: (str(v) if isinstance(v, (list, dict)) else v) for k, v in r.items()} for r in rows])
