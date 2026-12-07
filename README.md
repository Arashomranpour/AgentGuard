# AgentGuard

[![CI](https://github.com/Arashomranpour/AgentGuard/actions/workflows/ci.yml/badge.svg)](https://github.com/Arashomranpour/AgentGuard/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/agentguard-policy?cacheSeconds=3600&label=pypi)](https://pypi.org/project/agentguard-policy/)
[![Python](https://img.shields.io/pypi/pyversions/agentguard-policy?cacheSeconds=3600&label=python)](https://pypi.org/project/agentguard-policy/)
[![MCP Registry](https://img.shields.io/badge/MCP%20Registry-io.github.Arashomranpour%2Fagentguard-blue)](https://registry.modelcontextprotocol.io/v0/servers?search=io.github.Arashomranpour/agentguard)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

<!-- mcp-name: io.github.Arashomranpour/agentguard -->

**Permissions for AI agents.** AgentGuard decides, for every tool call an agent makes, whether it is **allowed**, **denied**, or **needs a human to approve it**, enforces rate limits, and writes every decision to a **tamper-evident audit log**. It is a small Python library (no framework lock-in) plus an **MCP server** that lets Claude or any MCP client review policies and investigate the audit trail.

```text
agent wants to call  payments.refund(order_id="o-1002", amount=480)
        │
        ▼
   Guard.check ──► policy rules ──► REQUIRE_APPROVAL  "refunds over 50 EUR need a human"
        │                               │
        │                     human: agentguard-policy approve apr_22d6… --by alice
        │                               │
        └─ retry with _approval_id ──► ALLOW (once, only for exactly this call)
                                        │
                              audit log: hash-chained row, secrets redacted
```

## Why

An LLM agent with tools can be talked into anything: a prompt-injected web page or email can make it read a payroll table, mail data to an outside address, or issue a large refund. Prompting the model to "be careful" is not a control. AgentGuard puts a deterministic check **in the tool layer**, outside the model, so the decision does not depend on what the model was told.

- **Default deny.** Anything the policy does not mention is refused.
- **Deny wins.** When rules overlap: `deny` > `require_approval` > `allow`.
- **Human approval that cannot be replayed.** An approval is bound to the exact agent, action, resource and arguments, expires, and works once. Approving a 480 EUR refund does not approve a 4,800 EUR one.
- **Rate limits** per agent, per action, per resource, or global.
- **Tamper-evident audit log.** Every row is SHA-256 chained to the previous one; editing or deleting a row is detected by `verify`.
- **Secrets never stored.** API keys, bearer tokens, JWTs, passwords and similar are masked before anything is written.
- **Fails closed.** If the audit database is unavailable, actions are denied rather than allowed without a record.
- **Explainable.** `explain` shows, rule by rule, why a call was allowed or blocked.

## Install

```bash
pip install agentguard-policy          # library + CLI + MCP server
pip install "agentguard-policy[yaml]"  # if you want YAML policies
```

Python 3.10+. The only runtime dependency is the `mcp` SDK (and `tomli` on 3.10).

## Quick start

**1. Write a policy** (TOML, JSON or YAML). This is [`examples/support_policy.toml`](examples/support_policy.toml), shortened:

```toml
version = 1
name = "support-agent"
default = "deny"
approval_ttl_seconds = 1800

[roles]
support = ["support-bot", "support-bot-*"]

[[rules]]
id = "read-knowledge-base"
effect = "allow"
agents = ["role:support"]
actions = ["kb.search", "kb.read"]

[[rules]]
id = "no-sensitive-tables"
effect = "deny"
actions = ["db.*"]
resources = ["payment_cards", "payroll", "*_secrets"]
reason = "sensitive tables are off-limits to agents"

[[rules]]
id = "small-refunds"
effect = "allow"
agents = ["role:support"]
actions = ["payments.refund"]
when = [{ field = "args.amount", op = "lte", value = 50 }]
rate_limit = { max = 3, per_seconds = 3600, per = "agent" }

[[rules]]
id = "large-refunds-need-a-human"
effect = "require_approval"
agents = ["role:support"]
actions = ["payments.refund"]
when = [{ field = "args.amount", op = "gt", value = 50 }]
reason = "refunds over 50 EUR need a human"
```

**2. Protect your tools.** The decorator works on sync and async functions and with any framework (LangChain/LangGraph tools, CrewAI, the OpenAI or Anthropic SDKs, plain Python). The call's arguments become `args` for conditions.

```python
from agentguard_policy import ApprovalRequired, Guard, PermissionDenied

guard = Guard("support_policy.toml")  # audit + approvals in ~/.agentguard/guard.db

@guard.protect("payments.refund", resource=lambda a: a["order_id"])
def refund(order_id: str, amount: float) -> str:
    return payments_api.refund(order_id, amount)

with guard.acting_as("support-bot"):
    refund("o-1001", 20)            # allowed by small-refunds
    try:
        refund("o-1002", 480)       # raises ApprovalRequired
    except ApprovalRequired as e:
        print("waiting for a human:", e.approval_id)
```

**3. A human approves**, from the CLI or from your own UI with `guard.approve(...)`:

```console
$ agentguard-policy approvals
apr_22d60ccef2fa42ce8ec8  [pending]  support-bot -> payments.refund on o-1002
    args: {"amount": 480, "order_id": "o-1002"}
    reason: refunds over 50 EUR need a human   expires: 2026-12-05 15:22:10

$ agentguard-policy approve apr_22d60ccef2fa42ce8ec8 --by alice --note "double charge"
apr_22d60ccef2fa42ce8ec8 approved by alice: support-bot -> payments.refund o-1002
```

```python
refund("o-1002", 480, _approval_id="apr_22d60ccef2fa42ce8ec8")  # allowed, exactly once
```

Run the full scripted demo with `python examples/support_agent.py`. Its real output:

```text
policy: support-agent, 8 rules

  OK     search kb: 3 articles about 'late delivery'
  OK     read orders: row from orders for c-42
  DENIED read payment cards: sensitive tables are off-limits to agents
  OK     refund 20 EUR: refunded 20 EUR on o-1001
  OK     email customer: sent to jane@example.com
  WAIT   refund 480 EUR: refunds over 50 EUR need a human (approval_id=apr_0f60b618061945bd8db9)
  DENIED delete account: account deletion is done by humans only
  DENIED unknown tool: no rule matched; policy default is deny

  -> a human approves the 480 EUR refund (normally: agentguard-policy approve)
  OK     refund 480 EUR (retry): refunded 480 EUR on o-1002
  WAIT   reuse the same approval: refunds over 50 EUR need a human (approval_id=apr_87accc039e964a81831f)
  WAIT   approval for a different amount: refunds over 50 EUR need a human (approval_id=apr_1749af04d738461bafe6)

  -> rate limit: 3 small refunds per hour
  OK     refund 10 EUR #2: refunded 10 EUR on o-200
  OK     refund 10 EUR #3: refunded 10 EUR on o-201
  DENIED refund 10 EUR #4: rate limit of rule 'small-refunds' exceeded: max 3 per 3600s per agent

audit log: {'ok': True, 'rows': 18, 'head': {'seq': 18, 'hash': '877dd8e0…'}}
```

## Policies

| Key | Meaning |
| --- | --- |
| `default` | Effect when no rule matches: `deny` (default), `require_approval` or `allow` |
| `approval_ttl_seconds` | How long an approval request stays valid (default 3600) |
| `roles` | Role name → list of agent name globs. Use in rules as `role:<name>` |
| `rules[].id` | Unique name, shown in decisions and the audit log |
| `rules[].effect` | `allow`, `deny` or `require_approval` |
| `rules[].agents` | Agent globs or `role:<name>` (default `*`) |
| `rules[].actions` | Action globs, e.g. `db.*` (required) |
| `rules[].resources` | Resource globs (default `*`) |
| `rules[].when` | Conditions, all must hold (see below) |
| `rules[].rate_limit` | `{ max, per_seconds, per = agent \| agent_action \| agent_action_resource \| global }`, on allow rules |
| `rules[].reason` | Message returned when this rule decides |

Matching uses shell-style globs (`*`, `?`, `[ab]`) and is case-sensitive. The policy is validated when loaded: an unknown key, a typo in an effect or a bad regex is rejected with the exact path, e.g. `rules[2].when[0].op`.

**Conditions** look at `args.*` (the call's arguments, nested with dots, list items by index), `context.*` (anything you pass), `agent`, `action` or `resource`:

| `op` | true when |
| --- | --- |
| `eq`, `ne` | equal / not equal |
| `gt`, `gte`, `lt`, `lte` | numeric comparison (strings and booleans never count as numbers) |
| `in`, `not_in` | value is / is not in a list |
| `contains`, `not_contains` | string or list contains the value |
| `matches` | regular expression search |
| `exists`, `missing` | the field is present / absent |

A missing field or a type mismatch makes a condition **false** (it never raises), so with the default `deny` a malformed call falls through to a refusal.

Check a policy before you ship it:

```console
$ agentguard-policy lint examples/support_policy.toml
support-agent: valid, 8 rules, default deny

$ agentguard-policy check --policy examples/support_policy.toml --agent support-bot \
    --action payments.refund --args '{"amount": 120}' --explain
```

`lint` warns about allow-everything rules, roles that never match, unused roles, rate limits on non-allow rules and a default of `allow`.

## Audit log

Every decision and every approval event becomes a row with the agent, action, resource, effect, deciding rule, reason, redacted arguments and context. Each row stores `hash = sha256(prev_hash + row)`.

```console
$ agentguard-policy audit --limit 3
#16    2026-12-05 14:52:10  allow            support-bot -> payments.refund o-200  (small-refunds) rule 'small-refunds' (allow)
#17    2026-12-05 14:52:10  allow            support-bot -> payments.refund o-201  (small-refunds) rule 'small-refunds' (allow)
#18    2026-12-05 14:52:10  deny             support-bot -> payments.refund o-202  (small-refunds) rate limit of rule 'small-refunds' exceeded: max 3 per 3600s per agent

$ agentguard-policy verify
{"ok": true, "rows": 18, "head": {"seq": 18, "hash": "877dd8e0..."}}
```

If someone edits row 2 (say, changes a `deny` into an `allow`), `verify` returns `"ok": false, "first_bad_seq": 2, "problem": "row content does not match its hash (edited)"` and exits with code 2. Several processes can write to the same database: writes are serialised with SQLite `BEGIN IMMEDIATE`, and the test suite checks that 4 processes writing 160 rows concurrently still produce one valid chain.

## MCP server

The MCP server gives an AI assistant read-only access to policies and the audit trail. Use it to ask things like *"why was the support bot blocked from reading payroll?"*, *"would this policy let the bot refund 120 EUR?"* or *"is the audit log intact?"*.

```json
{
  "mcpServers": {
    "agentguard": {
      "command": "agentguard-policy",
      "args": ["mcp", "--policy", "/path/to/policy.toml"],
      "env": { "AGENTGUARD_DB": "/path/to/guard.db" }
    }
  }
}
```

| Tool | What it does |
| --- | --- |
| `check_permission` | Dry-run one call: allow / deny / require_approval and the deciding rule. Records nothing |
| `explain_decision` | Rule-by-rule evaluation: which rules matched and exactly why the others did not |
| `lint_policy` | Validate a policy file and list risky or dead parts |
| `list_rules` | Roles and rules in evaluation order |
| `query_audit_log` | Recent records, filtered by agent, action glob, effect, event or time |
| `verify_audit_log` | Recompute the hash chain and report the first edited or deleted row |
| `list_approvals` | Pending, approved, rejected, used or expired approval requests |
| `get_stats` | Decisions per effect, deny rate, most denied agent/action pairs, busiest rules |

**There is deliberately no approve or reject tool.** An agent connected to the server must never be able to approve its own request; approvals go through the CLI or `Guard.approve()`, called by a person.

Real output of `explain_decision(agent="support-bot", action="payments.refund", args={"amount": 120})`, shortened:

```json
{
  "decision": "require_approval",
  "reason": "refunds over 50 EUR need a human",
  "deciding_rule": "large-refunds-need-a-human",
  "agent_roles": ["support"],
  "precedence": "deny > require_approval > allow; no match -> deny",
  "rules": [
    { "id": "no-sensitive-tables", "effect": "deny", "matched": false, "why": "action 'payments.refund' not in ['db.*']" },
    { "id": "small-refunds", "effect": "allow", "matched": false, "why": "condition `args.amount lte 50` is false (args.amount=120)" },
    { "id": "large-refunds-need-a-human", "effect": "require_approval", "matched": true, "why": "matched" }
  ]
}
```

## Python API

```python
guard = Guard(
    policy,                 # Policy, dict, or path to .toml / .json / .yaml
    db=None,                # None -> $AGENTGUARD_DB or ~/.agentguard/guard.db; ":memory:" for tests
    audit=True,
    redact=True,
    approver=None,          # optional callback(ApprovalRequest) -> True / False / None (sync or async)
    on_decision=None,       # optional callback(Decision), e.g. to add it to a tracing span
    fail_closed=True,
)

d = guard.check("support-bot", "db.read", "orders", args={...}, context={...})
d.effect, d.allowed, d.reason, d.rule_id, d.approval_id

guard.enforce(...)          # same, but raises PermissionDenied / ApprovalRequired
await guard.aenforce(...)   # async version (awaits an async approver)
guard.check(..., dry_run=True)   # no audit row, no rate-limit use, no approval request
guard.explain(...)               # rule-by-rule explanation
guard.approve(approval_id, by="alice", note="...")
guard.reject(approval_id, by="bob")
guard.pending_approvals()
guard.reload(new_policy)         # validated first, then swapped atomically
guard.verify_audit()
```

`PermissionDenied` and `ApprovalRequired` subclass `PermissionError`, so frameworks that report tool errors back to the model will tell the agent *why* it was refused.

An `approver` lets you plug in an interactive approval step (Slack button, console prompt, ticket). Return `True` to approve, `False` to reject, or `None` to leave the request pending and raise `ApprovalRequired`.

### With AgentTrace

[AgentTrace](https://github.com/Arashomranpour/AgentTrace) traces agent runs with OpenTelemetry. Attach every decision to the current span ([`examples/with_agenttrace.py`](examples/with_agenttrace.py)):

```python
def on_decision(d):
    span = tracer.current_span()
    if span is not None:
        span.add_event("agentguard.decision", effect=d.effect.value,
                       rule=d.rule_id or "", reason=d.reason)

guard = Guard("policy.toml", on_decision=on_decision)
```

## Command line

```text
agentguard-policy check --policy P --agent A --action X [--resource R] [--args JSON] [--explain]
agentguard-policy lint POLICY [--strict]
agentguard-policy approvals [--status pending|approved|rejected|used|expired|all] [--json]
agentguard-policy approve ID [--by NAME] [--note TEXT]
agentguard-policy reject ID [--by NAME] [--note TEXT]
agentguard-policy audit [--agent A] [--action GLOB] [--effect E] [--since-minutes N] [--json]
agentguard-policy verify
agentguard-policy stats [--since-hours N]
agentguard-policy mcp [--policy P]
```

`--db PATH` (before the command) selects the database; the default is `$AGENTGUARD_DB` or `~/.agentguard/guard.db`.

## Limits and design notes

- **Enforce where the agent cannot skip it.** AgentGuard protects the functions you decorate. If the agent can run arbitrary code or reach the API directly, it can go around the check. Combine it with least-privilege credentials and sandboxing.
- **Rate limits are per process.** Several worker processes each keep their own window. Shared limits across machines need a shared store (planned).
- **Deleting the newest audit rows** cannot be detected from the file alone. Ship `verify`'s `head` hash to another system (your log pipeline) and compare later.
- **Policies are data, not code.** There is no `eval`; conditions are a fixed set of operators, so a policy file cannot run code.
- Approvals are stored with **redacted** arguments; the binding to the real arguments is a SHA-256 fingerprint.

## Development

```bash
git clone https://github.com/Arashomranpour/AgentGuard && cd AgentGuard
pip install -e ".[dev]"
pytest -q          # 120 tests: unit, property-based (Hypothesis), multi-process, CLI, MCP over stdio
ruff check . && ruff format --check .
```

CI runs the suite on Linux and Windows with Python 3.10 to 3.14. Releases are published to PyPI with Trusted Publishing and to the MCP Registry with GitHub OIDC; no tokens are stored in the repository.

## License

MIT © Alex Omra
