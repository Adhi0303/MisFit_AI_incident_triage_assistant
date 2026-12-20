# AI Incident Triage Assistant

Helps an on-call human decide what to do next with a noisy incident report. The LLM proposes; deterministic code enforces safety; a human approves anything high-impact. See [MODULES.md](MODULES.md) for the build spec.

> Status: M0–M6 done (schemas, mock data, loader, signals, retrieval, triagers, validation). Remaining pipeline modules in progress.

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
