from __future__ import annotations

import sqlite3
import subprocess
import sys
import textwrap
from contextlib import contextmanager
from pathlib import Path

import pytest

from agentguard_policy import Guard, GuardStore, Redactor
from agentguard_policy.redaction import MASK


def filled(db: str, n: int = 5) -> Guard:
    g = Guard({"rules": [{"effect": "allow", "actions": "a"}]}, db=db)
    for i in range(n):
        g.check("bot", "a" if i % 2 == 0 else "b", f"r{i}", {"i": i})
    return g


@contextmanager
def raw(db: str):
    conn = sqlite3.connect(db, isolation_level=None)
    try:
        yield conn
    finally:
        conn.close()


def test_chain_verifies(db):
    g = filled(db)
    result = g.verify_audit()
    assert result == {"ok": True, "rows": 5, "head": result["head"]}
    assert result["head"]["seq"] == 5


@pytest.mark.parametrize(
    "sql, problem",
    [
        ("UPDATE audit SET effect='allow' WHERE seq=2", "edited"),
        ('UPDATE audit SET data=\'{"args":{"i":99}}\' WHERE seq=3', "edited"),
        ("DELETE FROM audit WHERE seq=3", "missing"),
        ("UPDATE audit SET prev_hash='" + "f" * 64 + "' WHERE seq=4", "does not link"),
    ],
)
def test_tampering_is_detected(db, sql, problem):
    filled(db).close()
    with raw(db) as c:
        c.execute(sql)
    result = GuardStore(db).verify_audit()
    assert result["ok"] is False and problem in result["problem"]
    assert result["first_bad_seq"] in (2, 3, 4)


def test_recomputing_one_hash_still_breaks_the_next_link(db):
    filled(db).close()
    from agentguard_policy.store import _row_hash

    with raw(db) as c:
        c.row_factory = sqlite3.Row
        c.execute("UPDATE audit SET effect='allow' WHERE seq=2")
        row = dict(c.execute("SELECT * FROM audit WHERE seq=2").fetchone())
        c.execute("UPDATE audit SET hash=? WHERE seq=2", (_row_hash(row["prev_hash"], row),))
    result = GuardStore(db).verify_audit()
    assert not result["ok"] and result["first_bad_seq"] == 3


def test_audit_filters(db):
    g = filled(db, 6)
    assert len(g.store.audit(effect="allow")) == 3
    assert len(g.store.audit(action="a*")) == 3
    assert len(g.store.audit(agent="nobody")) == 0
    assert len(g.store.audit(limit=2)) == 2
    assert len(g.store.audit(since=0)) == 6
    stats = g.store.stats()
    assert stats["decisions"] == 6 and stats["deny_rate"] == 0.5
    assert stats["top_denied"][0] == {"agent": "bot", "action": "b", "n": 3}


def test_readonly_store_cannot_write(db):
    filled(db).close()
    ro = GuardStore(db, readonly=True)
    assert len(ro.audit()) == 5 and ro.verify_audit()["ok"]
    with pytest.raises(sqlite3.OperationalError):
        ro.append("decision")


WRITER = textwrap.dedent(
    """
    import sys
    from agentguard_policy import Guard
    g = Guard({"rules": [{"effect": "allow", "actions": "*"}]}, db=sys.argv[1])
    for i in range(int(sys.argv[2])):
        g.check(sys.argv[3], "tool.call", str(i))
    """
)


def test_many_processes_share_one_chain(db):
    Guard({}, db=db).close()  # create schema first
    procs = [
        subprocess.Popen([sys.executable, "-c", WRITER, db, "40", f"agent-{k}"]) for k in range(4)
    ]
    assert all(p.wait(timeout=120) == 0 for p in procs)
    result = GuardStore(db).verify_audit()
    assert result["ok"] and result["rows"] == 160


def test_redactor():
    r = Redactor()
    out = r(
        {
            "password": "hunter2",
            "API_KEY": "x",
            "nested": {"Authorization": "Bearer abc", "ok": 1, "token": ""},
            "text": "use sk-abcdefghijklmnopqrstuv and ghp_abcdefghijklmnopqrstuvwxyz0123",
            "aws": "AKIAABCDEFGHIJKLMNOP",
            "jwt": "eyJhbGciOiJIUzI1.eyJzdWIiOiIxMjM0.SflKxwRJSMeKKF2QT4f",
            "list": [{"secret": 1}, "Bearer abcdefghijklmnopqrstuvwxyz"],
            "obj": object.__new__(type("Thing", (), {"__repr__": lambda s: "Thing()"})),
            "n": 3,
            "none": None,
        }
    )
    assert out["password"] == out["API_KEY"] == MASK
    assert out["nested"] == {"Authorization": MASK, "ok": 1, "token": ""}
    assert "sk-" not in out["text"] and "ghp_" not in out["text"]
    assert out["aws"] == MASK and out["jwt"] == MASK
    assert out["list"] == [{"secret": MASK}, MASK]
    assert out["obj"] == "Thing()" and out["n"] == 3 and out["none"] is None
    assert Redactor(enabled=False)({"password": "p"}) == {"password": "p"}
    assert Redactor(max_chars=5)("abcdefgh") == "abcde...[+3 chars]"
    deep: dict = {}
    cur = deep
    for _ in range(20):
        cur["x"] = {}
        cur = cur["x"]
    assert "[...]" in repr(Redactor()(deep))


def test_secrets_never_reach_the_database(db):
    g = Guard({"rules": [{"effect": "allow", "actions": "*"}]}, db=db)
    g.check(
        "bot",
        "http.call",
        "",
        {"headers": {"Authorization": "Bearer sekret-token-123456"}, "password": "hunter2"},
    )
    g.close()
    wal = Path(db + "-wal")
    blob = Path(db).read_bytes() + (wal.read_bytes() if wal.exists() else b"")
    assert b"hunter2" not in blob and b"sekret-token" not in blob
