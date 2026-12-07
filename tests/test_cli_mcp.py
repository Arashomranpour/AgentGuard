from __future__ import annotations

import json
import subprocess
import sys

import pytest

from agentguard_policy import Guard, __version__
from agentguard_policy import mcp_server as srv
from agentguard_policy.cli import main

from .conftest import SUPPORT_POLICY

P = str(SUPPORT_POLICY)


def run(capsys, *argv):
    code = main(list(argv))
    out = capsys.readouterr()
    return code, out.out, out.err


@pytest.fixture
def seeded(db):
    g = Guard(SUPPORT_POLICY, db=db)
    g.check("support-bot", "kb.search")
    g.check("support-bot", "db.read", "payroll")
    aid = g.check("support-bot", "payments.refund", "o-9", {"amount": 300}).approval_id
    g.close()
    return db, aid


# --------------------------------------------------------------------------- CLI


def test_cli_check_and_explain(capsys):
    code, out, _ = run(
        capsys, "check", "--policy", P, "--agent", "support-bot", "--action", "kb.search"
    )
    assert code == 0 and json.loads(out)["effect"] == "allow"
    code, out, _ = run(
        capsys,
        "check",
        "--policy",
        P,
        "--agent",
        "support-bot",
        "--action",
        "payments.refund",
        "--args",
        '{"amount": 75}',
    )
    assert code == 1 and json.loads(out)["effect"] == "require_approval"
    code, out, _ = run(
        capsys,
        "check",
        "--policy",
        P,
        "--agent",
        "support-bot",
        "--action",
        "payments.refund",
        "--args",
        '{"amount": 75}',
        "--explain",
    )
    assert json.loads(out)["deciding_rule"] == "large-refunds-need-a-human"
    with pytest.raises(SystemExit):
        main(["check", "--policy", P, "--agent", "a", "--action", "b", "--args", "[1]"])
    with pytest.raises(SystemExit):
        main(["check", "--policy", P, "--agent", "a", "--action", "b", "--args", "{bad"])


def test_cli_lint(capsys, tmp_path):
    code, out, _ = run(capsys, "lint", P)
    assert code == 0 and "valid, 8 rules" in out
    bad = tmp_path / "p.json"
    bad.write_text(json.dumps({"rules": [{"effect": "allow", "actions": "*"}]}))
    code, out, _ = run(capsys, "lint", str(bad), "--strict")
    assert code == 1 and "allows every agent" in out
    bad.write_text(json.dumps({"rules": [{"effect": "nope", "actions": "*"}]}))
    code, _, err = run(capsys, "lint", str(bad))
    assert code == 2 and "rules[0].effect" in err


def test_cli_approval_flow(capsys, seeded):
    db, aid = seeded
    code, out, _ = run(capsys, "--db", db, "approvals")
    assert code == 0 and aid in out and '"amount": 300' in out
    code, out, _ = run(capsys, "--db", db, "approve", aid, "--by", "alice", "--note", "ok")
    assert code == 0 and "approved by alice" in out
    code, _, err = run(capsys, "--db", db, "approve", aid, "--by", "alice")
    assert code == 1 and "not pending" in err
    code, _, err = run(capsys, "--db", db, "reject", "apr_missing", "--by", "bob")
    assert code == 1 and "no approval request" in err
    code, out, _ = run(capsys, "--db", db, "approvals", "--status", "approved", "--json")
    assert json.loads(out)[0]["decided_by"] == "alice"
    code, out, _ = run(capsys, "--db", db, "approvals")
    assert "no pending approval requests" in out
    # the agent can now use it
    g = Guard(SUPPORT_POLICY, db=db)
    assert g.check(
        "support-bot", "payments.refund", "o-9", {"amount": 300}, approval_id=aid
    ).allowed


def test_cli_audit_verify_stats(capsys, seeded):
    db, _ = seeded
    code, out, _ = run(capsys, "--db", db, "audit")
    assert code == 0 and "payroll" in out and "approval_requested" in out
    code, out, _ = run(capsys, "--db", db, "audit", "--effect", "deny", "--json")
    assert [r["resource"] for r in json.loads(out)] == ["payroll"]
    code, out, _ = run(capsys, "--db", db, "verify")
    assert code == 0 and json.loads(out)["ok"]
    code, out, _ = run(capsys, "--db", db, "stats")
    assert json.loads(out)["pending_approvals"] == 1
    import sqlite3
    from contextlib import closing

    with closing(sqlite3.connect(db)) as c, c:
        c.execute("UPDATE audit SET effect='allow' WHERE resource='payroll'")
    code, out, _ = run(capsys, "--db", db, "verify")
    assert code == 2 and json.loads(out)["ok"] is False


def test_cli_version(capsys):
    with pytest.raises(SystemExit) as e:
        main(["--version"])
    assert e.value.code == 0 and __version__ in capsys.readouterr().out


# --------------------------------------------------------------------------- MCP tools


@pytest.fixture
def configured(seeded, monkeypatch):
    db, aid = seeded
    monkeypatch.setitem(srv._config, "policy", P)
    monkeypatch.setitem(srv._config, "db", db)
    return db, aid


def test_mcp_policy_tools(configured):
    d = srv.check_permission("support-bot", "payments.refund", "o-1", {"amount": 10})
    assert d["ok"] and d["effect"] == "allow" and d["rule_id"] == "small-refunds"
    e = srv.explain_decision("support-bot", "db.read", "payroll")
    assert e["decision"] == "deny" and e["deciding_rule"] == "no-sensitive-tables"
    assert srv.lint_policy()["warnings"] == []
    rules = srv.list_rules()
    assert rules["roles"]["support"] == ["support-bot", "support-bot-*"]
    assert rules["rules"][3]["when"] == ["args.amount lte 50"]


def test_mcp_check_has_no_side_effects(configured):
    db, _ = configured
    before = srv.query_audit_log(limit=100)["count"]
    for _ in range(10):
        srv.check_permission("support-bot", "payments.refund", "o", {"amount": 500})
    assert srv.query_audit_log(limit=100)["count"] == before
    assert srv.list_approvals()["count"] == 1


def test_mcp_audit_tools(configured):
    db, aid = configured
    log = srv.query_audit_log(effect="deny")
    assert log["count"] == 1 and log["records"][0]["resource"] == "payroll"
    assert "time" in log["records"][0] and "prev_hash" not in log["records"][0]
    assert srv.query_audit_log(action="payments.*", since_minutes=60)["count"] == 2
    assert srv.verify_audit_log()["ok"] is True and srv.verify_audit_log()["rows"] == 4
    a = srv.list_approvals()
    assert a["approvals"][0]["id"] == aid and "fingerprint" not in a["approvals"][0]
    assert srv.list_approvals(status="bogus")["ok"] is False
    assert srv.list_approvals(status="all")["count"] == 1
    s = srv.get_stats()
    assert s["decisions"] == 3 and s["pending_approvals"] == 1


def test_mcp_has_no_approval_tools():
    import asyncio

    names = {t.name for t in asyncio.run(srv.mcp.list_tools())}
    assert names == {
        "check_permission",
        "explain_decision",
        "lint_policy",
        "list_rules",
        "query_audit_log",
        "verify_audit_log",
        "list_approvals",
        "get_stats",
    }
    assert not any("approve" in n or "reject" in n for n in names)


def test_mcp_errors(monkeypatch, tmp_path):
    monkeypatch.setitem(srv._config, "policy", None)
    monkeypatch.setitem(srv._config, "db", str(tmp_path / "none.db"))
    monkeypatch.delenv("AGENTGUARD_POLICY", raising=False)
    assert "no policy configured" in srv.check_permission("a", "b")["error"]
    assert "no AgentGuard database" in srv.query_audit_log()["error"]
    assert srv.get_stats()["ok"] is False and srv.verify_audit_log()["ok"] is False
    bad = tmp_path / "bad.toml"
    bad.write_text('[[rules]]\neffect = "allow"\n')
    r = srv.lint_policy(str(bad))
    assert r["ok"] is False and r["path"] == "rules[0].actions"


def test_mcp_stdio_end_to_end(seeded):
    pytest.importorskip("mcp")
    import asyncio

    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    db, aid = seeded

    async def go():
        params = StdioServerParameters(
            command=sys.executable,
            args=["-m", "agentguard_policy", "--db", db, "mcp", "--policy", P],
        )
        async with stdio_client(params) as (r, w), ClientSession(r, w) as s:
            await s.initialize()
            tools = {t.name for t in (await s.list_tools()).tools}
            res = await s.call_tool(
                "check_permission",
                {"agent": "support-bot", "action": "account.delete", "resource": "c-1"},
            )
            stats = await s.call_tool("get_stats", {})
            return tools, json.loads(res.content[0].text), json.loads(stats.content[0].text)

    tools, decision, stats = asyncio.run(go())
    assert len(tools) == 8
    assert decision["effect"] == "deny" and decision["rule_id"] == "never-delete-accounts"
    assert stats["pending_approvals"] == 1


def test_module_entrypoint_version():
    out = subprocess.run(
        [sys.executable, "-m", "agentguard_policy", "--version"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert out.stdout.strip() == f"agentguard-policy {__version__}"
