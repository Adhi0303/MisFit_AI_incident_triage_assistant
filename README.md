# AI Incident Triage Assistant

Helps an on-call human decide what to do next with a noisy incident report. The LLM proposes; deterministic code enforces safety; a human approves anything high-impact. See [MODULES.md](MODULES.md) for the build spec.

> Status: M0–M9 done (schemas, data, loader, signals, retrieval, triagers, validation, policy, mock tools, approval gate). Remaining pipeline modules in progress.

## Setup

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
copy .env.example .env      # optional: add a free GEMINI_API_KEY from aistudio.google.com
.\.venv\Scripts\python.exe -m pytest -q
```

No API key? The tool runs in offline (rules-only) mode.

## Try the deterministic layer (M3)

```powershell
.\.venv\Scripts\python.exe -m triage.signals evals\cases\07_downplayed_security.json
.\.venv\Scripts\python.exe -m triage.signals --title "API key visible in logs" --service payments-api
```

## Try evidence retrieval (M4)

```powershell
.\.venv\Scripts\python.exe -m triage.retrieval evals\cases\02_regression.json --debug
.\.venv\Scripts\python.exe -m triage.retrieval --title "password stored in plain text"
```

## Try the triager + validator (M5/M6)

```powershell
# offline (no key needed)
.\.venv\Scripts\python.exe -m triage.validate evals\cases\07_downplayed_security.json --mode offline
# live Gemini (needs GEMINI_API_KEY in .env)
.\.venv\Scripts\python.exe -m triage.validate evals\cases\02_regression.json --mode live
# inject a fault: invalid_json | timeout | hallucinate | downplay
.\.venv\Scripts\python.exe -m triage.validate evals\cases\02_regression.json --fault invalid_json
```

## Try the full safety flow (M7-M9)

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

## Run the whole thing (M10-M12)

```powershell
# one command, no API key needed; reports what is waiting for a human
.\.venv\Scripts\python.exe -m triage.cli run evals\cases\02_regression.json --offline --approval auto_deny
# in a real terminal: you decide each high-impact action by typing 'approve'
.\.venv\Scripts\python.exe -m triage.cli run evals\cases\02_regression.json --offline
# your own report
.\.venv\Scripts\python.exe -m triage.cli run --title "API key visible in logs" --service payments-api --offline
# the model misbehaves (invalid_json | timeout | hallucinate | downplay)
.\.venv\Scripts\python.exe -m triage.cli run evals\cases\07_downplayed_security.json --offline --fault downplay
# live Gemini (needs GEMINI_API_KEY in .env); default mode "auto" uses it when the key is set
.\.venv\Scripts\python.exe -m triage.cli run evals\cases\02_regression.json
# audit a run
.\.venv\Scripts\python.exe -m triage.cli traces
.\.venv\Scripts\python.exe -m triage.cli trace <run_id>
```
Exit codes: 0 ok, 1 usage/file/key problem, 2 internal pipeline error (a safe result is still printed). Add `--json` for a machine-readable summary.

## Evaluate (M13)

```powershell
.\.venv\Scripts\python.exe evals\run_evals.py --offline        # no key; writes evals\report.md
.\.venv\Scripts\python.exe evals\run_evals.py --live           # real Gemini; writes evals\report_live.md
.\.venv\Scripts\python.exe evals\run_evals.py --cases 01,07 --no-stress
```
Prints a pass/fail table, the fault-injection matrix (safety-critical cases while the model misbehaves) and the safety-critical pass rate. Exit code 1 if anything fails.
