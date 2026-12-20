"""Single source of truth for which tools exist and how risky each one is.

Impact labels come ONLY from here. The LLM never sets them, and M6/M7 overwrite
anything it claims. There is deliberately no resolve / close / downgrade / delete
tool: the system can only recommend, never close anything.

M8 (tools.py) implements the functions; this module only declares them so M5/M6
can reference tool names without importing side-effecting code.
"""
from __future__ import annotations

TOOL_IMPACT: dict[str, str] = {
    "create_ticket": "safe",
    "add_ticket_comment": "safe",
    "page_owner": "high_impact",
    "escalate_security": "high_impact",
    "propose_rollback": "high_impact",
}

TOOL_DESCRIPTIONS: dict[str, str] = {
    "create_ticket": "open a new ticket for this incident (runs automatically)",
    "add_ticket_comment": "add a comment to an existing ticket, e.g. the original of a duplicate (runs automatically)",
    "page_owner": "page the owning team's on-call engineer (HIGH IMPACT: needs human approval)",
    "escalate_security": "escalate to the security on-call (HIGH IMPACT: needs human approval)",
    "propose_rollback": "write a rollback proposal for the last deploy; never executes it (HIGH IMPACT: needs human approval)",
}


def impact_of(tool: str | None) -> str:
    """Impact of a tool. Manual steps (no tool) are 'safe' because the system executes nothing."""
    return TOOL_IMPACT.get(tool, "safe") if tool else "safe"
