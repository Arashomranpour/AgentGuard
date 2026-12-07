"""MCP server: lets an AI assistant inspect policies, dry-run permission checks and
read the audit log.

It deliberately has **no tool to approve or reject requests**: an agent must never be
able to approve its own actions. Humans approve with ``agentguard-policy approve`` or
``Guard.approve()`` in their own UI.
"""

from __future__ import annotations

import os
import sqlite3
import time
from pathlib import Path
from typing import Any

from mcp.server.fastmcp import FastMCP

from . import __version__
from .errors import PolicyError
from .guard import Guard
from .policy import Policy
from .store import GuardStore, default_db_path

mcp = FastMCP(
    "agentguard",
    instructions=(
        "AgentGuard enforces what AI agents may do (allow / deny / require human approval) "
        "and keeps a tamper-evident audit log. Use check_permission or explain_decision to "
        "test a policy before an agent acts, lint_policy to review a policy, and "
        "query_audit_log / get_stats / verify_audit_log to investigate what agents did. "
        "Approvals can only be granted by a human, not through this server."
    ),
)

_config: dict[str, str | None] = {"policy": None, "db": None}


def _policy_path(path: str | None = None) -> str | None:
    return path or _config["policy"] or os.environ.get("AGENTGUARD_POLICY")


def _db_path() -> str:
    return _config["db"] or default_db_path()


def _err(message: str, **extra: Any) -> dict[str, Any]:
    return {"ok": False, "error": message, **extra}


def _load(path: str | None = None) -> Policy | dict[str, Any]:
    p = _policy_path(path)
    if not p:
        return _err(
            "no policy configured: pass policy_path, start the server with --policy, "
            "or set AGENTGUARD_POLICY"
        )
    try:
        return Policy.from_file(p)
    except PolicyError as e:
        return _err(f"invalid policy: {e}", path=getattr(e, "path", ""), file=p)


def _reader() -> GuardStore | dict[str, Any]:
    db = _db_path()
    if db != ":memory:" and not Path(db).expanduser().exists():
        return _err(f"no AgentGuard database at {db} yet (no decisions recorded)")
    try:
        return GuardStore(db, readonly=True)
    except sqlite3.Error as e:
        return _err(f"cannot open {db}: {e}")


@mcp.tool()
def check_permission(
    agent: str,
    action: str,
    resource: str = "",
    args: dict[str, Any] | None = None,
    context: dict[str, Any] | None = None,
    policy_path: str | None = None,
) -> dict[str, Any]:
    """Dry-run: would this agent be allowed to do this action? Returns allow, deny or
    require_approval with the deciding rule. Nothing is recorded and no approval is created."""
    policy = _load(policy_path)
    if isinstance(policy, dict):
        return policy
    with Guard(policy, db=":memory:", audit=False) as g:
        d = g.check(agent, action, resource, args, context, dry_run=True)
    return {"ok": True, **d.to_dict(), "policy": policy.name}


@mcp.tool()
def explain_decision(
    agent: str,
    action: str,
    resource: str = "",
    args: dict[str, Any] | None = None,
    context: dict[str, Any] | None = None,
    policy_path: str | None = None,
) -> dict[str, Any]:
    """Rule-by-rule explanation of a decision: which rules matched and, for the rest,
    exactly why not (agent, action, resource or which condition failed)."""
    policy = _load(policy_path)
    if isinstance(policy, dict):
        return policy
    with Guard(policy, db=":memory:", audit=False) as g:
        return {"ok": True, **g.explain(agent, action, resource, args, context)}


@mcp.tool()
def lint_policy(policy_path: str | None = None) -> dict[str, Any]:
    """Validate a policy file and list risky or dead parts (allow-everything rules,
    unknown roles, unused roles, default allow)."""
    policy = _load(policy_path)
    if isinstance(policy, dict):
        return policy
    return {
        "ok": True,
        "policy": policy.name,
        "rules": len(policy.rules),
        "default": policy.default.value,
        "warnings": policy.lint(),
    }


@mcp.tool()
def list_rules(policy_path: str | None = None) -> dict[str, Any]:
    """List the policy's roles and rules in evaluation order."""
    policy = _load(policy_path)
    if isinstance(policy, dict):
        return policy
    return {
        "ok": True,
        "policy": policy.name,
        "default": policy.default.value,
        "roles": {k: list(v) for k, v in policy.roles.items()},
        "rules": [
            {
                "id": r.id,
                "effect": r.effect.value,
                "agents": list(r.agents),
                "actions": list(r.actions),
                "resources": list(r.resources),
                "when": [str(c) for c in r.when],
                "rate_limit": r.rate_limit.__dict__ if r.rate_limit else None,
                "reason": r.reason,
            }
            for r in policy.rules
        ],
    }


@mcp.tool()
def query_audit_log(
    agent: str | None = None,
    action: str | None = None,
    effect: str | None = None,
    event: str | None = None,
    since_minutes: float | None = None,
    limit: int = 30,
) -> dict[str, Any]:
    """Recent audit records, newest first. Filter by agent, action (glob, e.g.
    'payments.*'), effect (allow/deny/require_approval) or event (decision,
    approval_requested, approval_approved, approval_rejected)."""
    store = _reader()
    if isinstance(store, dict):
        return store
    since = time.time() - since_minutes * 60 if since_minutes else None
    try:
        rows = store.audit(
            agent=agent, action=action, effect=effect, event=event, since=since, limit=limit
        )
    finally:
        store.close()
    for r in rows:
        r.pop("prev_hash", None)
        r["time"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(r["ts"]))
    return {"ok": True, "count": len(rows), "records": rows}


@mcp.tool()
def verify_audit_log() -> dict[str, Any]:
    """Recompute the audit log's hash chain and report the first edited or deleted row."""
    store = _reader()
    if isinstance(store, dict):
        return store
    try:
        return {"ok": True, "database": _db_path(), **store.verify_audit()}
    finally:
        store.close()


@mcp.tool()
def list_approvals(status: str = "pending", limit: int = 30) -> dict[str, Any]:
    """Approval requests: pending (default), approved, rejected, used or expired.
    Read-only: approving is reserved for humans."""
    if status not in ("pending", "approved", "rejected", "used", "expired", "all"):
        return _err("status must be pending, approved, rejected, used, expired or all")
    store = _reader()
    if isinstance(store, dict):
        return store
    try:
        items = store.list_approvals(None if status == "all" else status, limit)
    finally:
        store.close()
    return {"ok": True, "count": len(items), "approvals": [a.to_dict() for a in items]}


@mcp.tool()
def get_stats(since_hours: float = 24) -> dict[str, Any]:
    """Decisions in a time window: counts per effect, deny rate, most denied
    agent/action pairs, busiest rules and open approvals."""
    store = _reader()
    if isinstance(store, dict):
        return store
    try:
        return {
            "ok": True,
            "window_hours": since_hours,
            **store.stats(time.time() - since_hours * 3600),
        }
    finally:
        store.close()


def serve(policy: str | None = None, db: str | None = None) -> None:
    _config["policy"] = policy
    _config["db"] = db
    mcp.run()


__all__ = ["mcp", "serve", "__version__"]
