"""Record every AgentGuard decision on the current AgentTrace span.

pip install agentguard-policy agenttrace-mcp
"""

from agenttrace import AgentTrace

from agentguard_policy import Decision, Guard, PermissionDenied

tracer = AgentTrace("support-agent", console=False, store=False)


def on_decision(d: Decision) -> None:
    span = tracer.current_span()
    if span is not None:
        span.add_event(
            "agentguard.decision", effect=d.effect.value, rule=d.rule_id or "", reason=d.reason
        )


guard = Guard(
    {"rules": [{"effect": "allow", "actions": "kb.search"}]},
    db=":memory:",
    on_decision=on_decision,
)


@guard.protect("kb.search", agent="support-bot")
def search_kb(query: str) -> str:
    return f"results for {query}"


@guard.protect("shell.exec", agent="support-bot")
def run_shell(cmd: str) -> str:
    return "never runs"


with tracer.trace("ticket-123"):
    with tracer.tool("search_kb"):
        print(search_kb("refund policy"))
    with tracer.tool("run_shell") as span:
        try:
            run_shell("cat /etc/passwd")
        except PermissionDenied as e:
            span.record_error(e)
            print("blocked:", e.decision.reason)
tracer.shutdown()
