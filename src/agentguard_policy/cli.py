"""Command line: ``agentguard-policy <command>``.

Humans use it to approve or reject requests, read and verify the audit log, and test
policies. ``agentguard-policy mcp`` starts the MCP server.
"""

from __future__ import annotations

import argparse
import getpass
import json
import sys
import time
from collections.abc import Sequence
from typing import Any

from . import __version__
from .errors import AgentGuardError, PolicyError
from .guard import Guard
from .policy import Policy
from .store import GuardStore, default_db_path


def _json(obj: Any) -> None:
    print(json.dumps(obj, indent=2, default=str, ensure_ascii=False))


def _parse_json(text: str | None, name: str) -> dict[str, Any]:
    if not text:
        return {}
    try:
        value = json.loads(text)
    except json.JSONDecodeError as e:
        raise SystemExit(f"--{name} is not valid JSON: {e}") from e
    if not isinstance(value, dict):
        raise SystemExit(f"--{name} must be a JSON object")
    return value


def _fmt_ts(ts: float | None) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts)) if ts else "-"


def _store(args: argparse.Namespace) -> GuardStore:
    return GuardStore(args.db or default_db_path())


def cmd_check(args: argparse.Namespace) -> int:
    policy = Policy.from_file(args.policy)
    with Guard(policy, db=":memory:", audit=False) as g:
        call = (args.agent, args.action, args.resource, _parse_json(args.args, "args"))
        ctx = _parse_json(args.context, "context")
        if args.explain:
            _json(g.explain(*call, ctx))
            return 0
        d = g.check(*call, ctx, dry_run=True)
    _json(d.to_dict())
    return 0 if d.allowed else 1


def cmd_lint(args: argparse.Namespace) -> int:
    policy = Policy.from_file(args.policy)
    warnings = policy.lint()
    print(f"{policy.name}: valid, {len(policy.rules)} rules, default {policy.default.value}")
    for w in warnings:
        print(f"  warning: {w}")
    return 1 if (warnings and args.strict) else 0


def cmd_approvals(args: argparse.Namespace) -> int:
    with _store(args) as store:
        items = store.list_approvals(None if args.status == "all" else args.status, args.limit)
    if args.json:
        _json([a.to_dict() for a in items])
        return 0
    if not items:
        print(f"no {args.status} approval requests")
    for a in items:
        target = f" on {a.resource}" if a.resource else ""
        print(f"{a.id}  [{a.status}]  {a.agent} -> {a.action}{target}")
        print(f"    args: {json.dumps(a.args, ensure_ascii=False, default=str)}")
        print(f"    reason: {a.reason}   expires: {_fmt_ts(a.expires_at)}")
        if a.decided_by:
            print(f"    decided by {a.decided_by} at {_fmt_ts(a.decided_at)} {a.note or ''}")
    return 0


def _decide(args: argparse.Namespace, approve: bool) -> int:
    by = args.by or getpass.getuser()
    try:
        with _store(args) as store:
            a = store.decide_approval(
                args.approval_id, approve=approve, by=by, note=args.note or "", now=time.time()
            )
    except (KeyError, ValueError) as e:
        print(f"error: {e.args[0]}", file=sys.stderr)
        return 1
    print(f"{a.id} {a.status} by {by}: {a.agent} -> {a.action} {a.resource}".rstrip())
    return 0


def cmd_audit(args: argparse.Namespace) -> int:
    since = time.time() - args.since_minutes * 60 if args.since_minutes else None
    with _store(args) as store:
        rows = store.audit(
            agent=args.agent, action=args.action, effect=args.effect, since=since, limit=args.limit
        )
    if args.json:
        _json(rows)
        return 0
    for r in reversed(rows):
        effect = r["effect"] or r["event"]
        target = f" {r['resource']}" if r["resource"] else ""
        print(
            f"#{r['seq']:<5} {_fmt_ts(r['ts'])}  {effect:<16} {r['agent'] or '-'} -> "
            f"{r['action'] or '-'}{target}  ({r['rule_id'] or '-'}) {r['reason'] or ''}"
        )
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    with _store(args) as store:
        result = store.verify_audit()
    _json(result)
    return 0 if result["ok"] else 2


def cmd_stats(args: argparse.Namespace) -> int:
    with _store(args) as store:
        _json(store.stats(time.time() - args.since_hours * 3600))
    return 0


def cmd_mcp(args: argparse.Namespace) -> int:
    from .mcp_server import serve

    serve(policy=args.policy, db=args.db)
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="agentguard-policy",
        description="AgentGuard: permissions, human approvals and audit log for AI agents.",
    )
    p.add_argument("--version", action="version", version=f"agentguard-policy {__version__}")
    p.add_argument("--db", help="database file (default: $AGENTGUARD_DB or ~/.agentguard/guard.db)")
    sub = p.add_subparsers(dest="command", required=True)

    c = sub.add_parser("check", help="dry-run a permission check against a policy file")
    c.add_argument("--policy", required=True)
    c.add_argument("--agent", required=True)
    c.add_argument("--action", required=True)
    c.add_argument("--resource", default="")
    c.add_argument("--args", help="call arguments as a JSON object")
    c.add_argument("--context", help="extra context as a JSON object")
    c.add_argument("--explain", action="store_true", help="show the rule-by-rule evaluation")
    c.set_defaults(func=cmd_check)

    lint = sub.add_parser("lint", help="validate a policy file and show warnings")
    lint.add_argument("policy")
    lint.add_argument("--strict", action="store_true", help="exit 1 if there are warnings")
    lint.set_defaults(func=cmd_lint)

    a = sub.add_parser("approvals", help="list approval requests")
    a.add_argument(
        "--status",
        default="pending",
        choices=["pending", "approved", "rejected", "used", "expired", "all"],
    )
    a.add_argument("--limit", type=int, default=50)
    a.add_argument("--json", action="store_true")
    a.set_defaults(func=cmd_approvals)

    for name, approve in (("approve", True), ("reject", False)):
        d = sub.add_parser(name, help=f"{name} a pending request")
        d.add_argument("approval_id")
        d.add_argument("--by", help="who decides (default: your OS user name)")
        d.add_argument("--note", default="")
        d.set_defaults(func=lambda ns, _a=approve: _decide(ns, _a))

    au = sub.add_parser("audit", help="show the audit log (oldest first)")
    au.add_argument("--agent")
    au.add_argument("--action", help="glob, e.g. 'payments.*'")
    au.add_argument("--effect", choices=["allow", "deny", "require_approval"])
    au.add_argument("--since-minutes", type=float)
    au.add_argument("--limit", type=int, default=50)
    au.add_argument("--json", action="store_true")
    au.set_defaults(func=cmd_audit)

    v = sub.add_parser("verify", help="verify the audit log hash chain")
    v.set_defaults(func=cmd_verify)

    s = sub.add_parser("stats", help="decision statistics")
    s.add_argument("--since-hours", type=float, default=24)
    s.set_defaults(func=cmd_stats)

    m = sub.add_parser("mcp", help="run the MCP server over stdio")
    m.add_argument("--policy", help="policy file (default: $AGENTGUARD_POLICY)")
    m.set_defaults(func=cmd_mcp)
    return p


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return int(args.func(args) or 0)
    except PolicyError as e:
        print(f"policy error: {e}", file=sys.stderr)
        return 2
    except AgentGuardError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
