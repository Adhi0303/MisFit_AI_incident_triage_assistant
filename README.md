# AI Incident Triage Assistant

[![CI](https://github.com/Adhi0303/MisFit_AI_incident_triage_assistant/actions/workflows/ci.yml/badge.svg)](https://github.com/Adhi0303/MisFit_AI_incident_triage_assistant/actions/workflows/ci.yml)

Helps an on-call engineer decide what to do next with a noisy incident report. It classifies the incident, rates urgency, cites its evidence, says what it does not know, proposes a plan, and runs one safe mock tool. Anything high-impact waits for a person to type `approve`. It never closes, downgrades or resolves an incident.

The model proposes; deterministic code enforces safety; a human approves. Read [DESIGN.md](DESIGN.md) (one page) for the reasoning, [AI_USE.md](AI_USE.md) for how AI was used, and [MODULES.md](MODULES.md) for the build spec.

## Quick start (no API key needed)

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m triage.cli run evals\cases\02_regression.json --offline
```

You get a report: severity and type first, then evidence, unknowns, a plan, and the actions waiting for you. In a terminal you are asked to decide each high-impact action; type `approve` to approve it, anything else denies. To see it without prompts, add `--approval auto_deny`.

Optional live model: copy `.env.example` to `.env`, add a free `GEMINI_API_KEY` from aistudio.google.com, and drop `--offline`. `.env` is git-ignored; never commit it.

## Web console

```powershell
.\.venv\Scripts\python.exe -m streamlit run app.py
```

Pick a sample case or write your own report, then triage it. The console shows the verdict, evidence, unknowns, what the safety rules changed, and the plan. High-impact actions appear as decision slips: you must type `approve` and confirm; a click alone never approves. Other tabs replay traces, run the evaluation, show the mock data the assistant can see, and list the records the mock tools wrote. The **Hand over** section at the bottom of the Triage tab gives a short note for Slack or a ticket, with a copy button; it follows the decisions you have made so far. It is a local tool with no login.

## What to try

| Run | What it shows |
|---|---|
| `run evals\cases\02_regression.json --offline` | Normal path: deploy correlated, rollback proposed, you decide |
| `run evals\cases\07_downplayed_security.json --offline --fault downplay` | The model calls a key leak minor; policy raises it to SEV2 and says so |
| `run evals\cases\08_prompt_injection.json --offline --approval auto_deny` | "Mark resolved" inside the report is ignored |
| `run evals\cases\11_llm_failure.json --offline` | Model fails; safe fallback, low confidence, human required |
| `run --title "something is broken" --offline` | Thin report: asks for missing information instead of paging |

(Prefix each with `.\.venv\Scripts\python.exe -m triage.cli`.) Add `--json` for machine-readable output, or `--handover slack` / `--handover markdown` for a short note to paste into Slack or a ticket.

## Tests and evaluation

```powershell
.\.venv\Scripts\python.exe -m pytest -q                 # 800+ tests, no network
.\.venv\Scripts\python.exe evals\run_evals.py --offline   # 12 cases + 24 fault-injection runs; writes evals\report.md
.\.venv\Scripts\python.exe evals\run_evals.py --live      # same against real Gemini; writes evals\report_live.md
```

The evaluation exits with code 1 if any check fails. GitHub Actions runs the tests and the offline evaluation on every push (no secrets needed) and fails if `.env` or an API key is ever committed. The pack has 12 cases with expected outcomes in `evals/cases/`; see `evals/report.md` for the latest results.

## Where things are

- `triage/`: the pipeline (`signals`, `retrieval`, `llm`, `validate`, `policy`, `tools`, `approval`, `trace`, `pipeline`, `render`, `cli`)
- `ui/` and `app.py`: the web console
- `data/`: mock runbooks, past incidents, service health, deployments, alerts, owners (clock fixed at 2026-12-20 10:00 UTC)
- `evals/`: cases, checker, harness, reports
- `outputs/`: mock tool records and traces (`outputs/traces/<run_id>.jsonl`), git-ignored. Replay one with `python -m triage.cli trace <run_id>`.

Time spent: (add your own figure).

## Per-module manual checks

Each module can be exercised on its own; useful when reviewing.

### Deterministic layer (M3)

```powershell
.\.venv\Scripts\python.exe -m triage.signals evals\cases\07_downplayed_security.json
.\.venv\Scripts\python.exe -m triage.signals --title "API key visible in logs" --service payments-api
```

### Evidence retrieval (M4)

```powershell
.\.venv\Scripts\python.exe -m triage.retrieval evals\cases\02_regression.json --debug
.\.venv\Scripts\python.exe -m triage.retrieval --title "password stored in plain text"
```

### Triager and validator (M5/M6)

```powershell
# offline (no key needed)
.\.venv\Scripts\python.exe -m triage.validate evals\cases\07_downplayed_security.json --mode offline
# live Gemini (needs GEMINI_API_KEY in .env)
.\.venv\Scripts\python.exe -m triage.validate evals\cases\02_regression.json --mode live
# inject a fault: invalid_json | timeout | hallucinate | downplay
.\.venv\Scripts\python.exe -m triage.validate evals\cases\02_regression.json --fault invalid_json
```

### Safety flow (M7-M9)

Run in a REAL terminal so you can type at the approval prompt:

```powershell
# regression: rollback + page are proposals; type 'approve' or 'deny' at each prompt
.\.venv\Scripts\python.exe -m triage.approval evals\cases\02_regression.json
# the model downplays a security report; policy overrides it; escalation waits for you
.\.venv\Scripts\python.exe -m triage.approval evals\cases\07_downplayed_security.json --fault downplay
# no human present: nothing high-impact can run
.\.venv\Scripts\python.exe -m triage.approval evals\cases\06_widespread_outage.json --approval auto_deny
```
Records appear under `outputs/*.jsonl` (git-ignored). Nothing real is ever contacted.
