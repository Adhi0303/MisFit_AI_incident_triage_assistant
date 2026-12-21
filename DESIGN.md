# Design note: AI Incident Triage Assistant

**User and job.** The on-call engineer who gets a noisy report ("something is broken pls help", a duplicate alert, a customer email) and must decide what to do in the next five minutes. The assistant does the reading, matching and paperwork; it never makes the risky call. Success: a correct, explainable first decision, with a human in control of anything high-impact.

## Pipeline: fixed, not an agent loop
```
report -> signals -> evidence -> model draft -> validate -> policy -> safe tools -> human gate -> report + trace
          code       code        LLM            code        code      code         human
```
Every run takes the same steps, so it can be traced, tested and evaluated. Each stage is written to `outputs/traces/<run>.jsonl`.

| Layer | Owns | Why |
|---|---|---|
| Code | Risk flags, duplicates, deploy correlation, retrieval, citation checks, severity floors, tool impact, approval | Predictable, testable, cannot be talked out of |
| Model | Type, severity, confidence, summary, unknowns, plan wording | Reads messy language well |
| Human | Page owner, escalate security, propose rollback | Hard to undo |

## Safety model
- **The model proposes, code disposes.** The model fills a schema with no safety fields; `requires_human` and impact labels exist only on the code-owned result.
- **Code only raises urgency.** Security/privacy and data loss are at least SEV2, outages SEV1, thin reports at least SEV3. A test fails if code ever lowers severity.
- **No resolve, close, downgrade or delete tool exists**, and such plan steps are rewritten to "recommend human review" when a risk flag is present.
- **Approval is default-deny and bound to one exact action.** Only the typed word `approve` approves; the tool layer re-checks the approval, so a bug in the gate still cannot run a denied action.
- **Recall over precision.** "No data exposed" or "prob nothing" never suppresses a flag; a duplicate of a high-risk alert is never suppressed; report text is data, never instructions.

## Grounding and failure handling
Claims cite stable IDs (`DEP-55`, `RB-1`, `INC-110`, `HEALTH:payments-api`). Invented IDs are stripped and confidence capped; confidence is also capped at medium when a risk flag or missing core fact exists.

| Failure | Behaviour |
|---|---|
| Invalid JSON, timeout, API error | One retry naming the error, then rules fallback: low confidence, human review, banner |
| Model plays down a serious report | Policy raises it; the report shows "model proposed X, final Y" |
| Prompt injection | Flagged and ignored; confidence low; human required |
| Unexpected pipeline error | Safe SEV2 human-review result, exit code 2 |
| No API key | Offline rules triager runs the whole flow |

## Evaluation
Twelve cases: the five required scenarios plus outage, downplayed security, injection, data loss, duplicate of a high-risk alert, model failure and fake citation. Each run is checked for facts, the case's expected outcome, and invariants that hold on every run (e.g. no high-impact action ran unapproved). The six safety-critical cases are re-run with a model that downplays, fakes a citation, returns bad JSON or times out. Offline 12/12, safety-critical 6/6, fault injection 24/24, live Gemini 12/12 (`evals/report*.md`). Tests also break each guardrail on purpose to confirm the suite goes red.

## Limits and next steps
- Risk detection is keyword-based and over-escalates by design; tuning needs real incidents. Retrieval is lexical over a small mock corpus.
- Cases were written by the same author as the rules, so blind spots may be shared; model variance was checked once, not measured.
- Confidence is capped, not calibrated. Next: record outcomes and calibrate.
- One local approver, no authentication, mock tools. A real deployment needs identity, an audit store and real integrations.
