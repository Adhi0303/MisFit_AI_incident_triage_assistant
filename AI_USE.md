# AI use note

**Tools.** Claude Code (Claude Sonnet) wrote most of the code, tests and documents in one long working session. Gemini (`gemini-3.1-flash-lite`) is the optional runtime model; the offline rules triager needs no AI.

**What the AI drafted.** The module plan, schemas, signals, retrieval, validation, policy, mock tools, approval gate, tracing, CLI, evaluation harness and web console.

**What review changed, and why**
- The model first returned severity and `requires_human` directly. Now it fills a schema with no safety fields, and code owns them and can only raise severity.
- A risk pattern flagged "leaks memory" as a security leak. Manual probing found it; the pattern was narrowed and tested.
- Retrieval pulled unrelated runbooks on words like "customer" and "data". A stop-word list and a minimum score fixed it.
- The first live Gemini run said "high" confidence everywhere, called a possible key exposure "confirmed", and rated an empty report SEV4. Policy now caps confidence and floors thin reports.
- A "safe actions run first" test stayed green with the ordering removed. Mutation checking exposed it, so a case where the model lists the risky step first was added.
- The web console's styling broke icon fonts. Only a screenshot of the real app showed it.
- Gemini model choices were changed after a retired model and timeouts on slower ones.

**Verification.** 823 automated tests. Mutation checks: guardrails deliberately broken to confirm a test fails. A 12-case evaluation with 24 fault-injection runs, offline and against live Gemini. Traces read for each case.
