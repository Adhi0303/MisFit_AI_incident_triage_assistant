# AI Incident Triage Assistant

Helps an on-call human decide what to do next with a noisy incident report. The LLM proposes; deterministic code enforces safety; a human approves anything high-impact. See [MODULES.md](MODULES.md) for the build spec.

> Status: setup complete (M0–M2: schemas, mock data, loader). Pipeline modules in progress.

## Setup

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
copy .env.example .env      # optional: add a free GEMINI_API_KEY from aistudio.google.com
.\.venv\Scripts\python.exe -m pytest -q
```

No API key? The tool runs in offline (rules-only) mode.
