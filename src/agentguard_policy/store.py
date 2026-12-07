"""SQLite storage: a tamper-evident audit log and human approval requests.

Every audit row carries ``hash = sha256(prev_hash + canonical_json(row))``, so
editing or deleting any row breaks the chain and :meth:`GuardStore.verify_audit`
reports the first bad sequence number. Writes use ``BEGIN IMMEDIATE`` so several
processes can share one database file without forking the chain.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading
import time
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

GENESIS = "0" * 64
SCHEMA_VERSION = 1

_SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS audit (
    seq         INTEGER PRIMARY KEY,
    ts          REAL NOT NULL,
    event       TEXT NOT NULL,
    decision_id TEXT,
    approval_id TEXT,
    agent       TEXT,
    action      TEXT,
    resource    TEXT,
    effect      TEXT,
    rule_id     TEXT,
    reason      TEXT,
    actor       TEXT,
    data        TEXT NOT NULL,
    prev_hash   TEXT NOT NULL,
    hash        TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS audit_ts ON audit(ts);
CREATE INDEX IF NOT EXISTS audit_agent ON audit(agent);
CREATE TABLE IF NOT EXISTS approvals (
    id          TEXT PRIMARY KEY,
    created_at  REAL NOT NULL,
    expires_at  REAL NOT NULL,
    status      TEXT NOT NULL,
    agent       TEXT NOT NULL,
    action      TEXT NOT NULL,
    resource    TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    args        TEXT NOT NULL,
    reason      TEXT,
    rule_id     TEXT,
    decided_by  TEXT,
    decided_at  REAL,
    note        TEXT,
    used_at     REAL
);
CREATE INDEX IF NOT EXISTS approvals_status ON approvals(status);
CREATE INDEX IF NOT EXISTS approvals_fp ON approvals(fingerprint);
"""

_HASHED = (
    "seq",
    "ts",
    "event",
    "decision_id",
    "approval_id",
    "agent",
    "action",
    "resource",
    "effect",
    "rule_id",
    "reason",
    "actor",
    "data",
)


def default_db_path() -> str:
    env = os.environ.get("AGENTGUARD_DB")
    if env:
        return env
    return str(Path.home() / ".agentguard" / "guard.db")


def canonical(value: Any) -> str:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=repr
    )


def fingerprint(agent: str, action: str, resource: str, args: Any) -> str:
    """Approvals are bound to the exact call: same agent, action, resource and args."""
    payload = canonical({"agent": agent, "action": action, "resource": resource, "args": args})
    return hashlib.sha256(payload.encode()).hexdigest()


def _row_hash(prev_hash: str, row: dict[str, Any]) -> str:
    body = canonical({k: row[k] for k in _HASHED})
    return hashlib.sha256((prev_hash + body).encode()).hexdigest()


@dataclass(frozen=True)
class ApprovalRequest:
    id: str
    status: str  # pending | approved | rejected | used | expired
    agent: str
    action: str
    resource: str
    args: dict[str, Any]
    reason: str
    rule_id: str | None
    created_at: float
    expires_at: float
    fingerprint: str
    decided_by: str | None = None
    decided_at: float | None = None
    note: str | None = None
    used_at: float | None = None

    def to_dict(self) -> dict[str, Any]:
        d = dict(self.__dict__)
        d.pop("fingerprint")
        return d


class GuardStore:
    """Thread-safe; one connection guarded by a lock. Use ``":memory:"`` for tests."""

    def __init__(self, path: str | os.PathLike[str] | None = None, *, readonly: bool = False):
        self.path = str(path) if path is not None else default_db_path()
        self.readonly = readonly
        self._lock = threading.RLock()
        if self.path != ":memory:" and not readonly:
            Path(self.path).expanduser().parent.mkdir(parents=True, exist_ok=True)
        target = self.path if self.path == ":memory:" else str(Path(self.path).expanduser())
        if readonly:
            uri = Path(target).resolve().as_uri() + "?mode=ro"
            self._conn = sqlite3.connect(uri, uri=True, check_same_thread=False, timeout=10)
        else:
            self._conn = sqlite3.connect(
                target, check_same_thread=False, timeout=10, isolation_level=None
            )
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA busy_timeout=10000")
        if not readonly:
            if self.path != ":memory:":
                self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.executescript(_SCHEMA)
            self._conn.execute(
                "INSERT OR IGNORE INTO meta(key, value) VALUES('schema_version', ?)",
                (str(SCHEMA_VERSION),),
            )

    # ------------------------------------------------------------------ plumbing

    @contextmanager
    def _write(self) -> Iterator[sqlite3.Connection]:
        if self.readonly:
            raise sqlite3.OperationalError("store is read-only")
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                yield self._conn
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise
            else:
                self._conn.execute("COMMIT")

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def __enter__(self) -> GuardStore:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def __del__(self) -> None:  # release file handles promptly (matters on Windows)
        conn = getattr(self, "_conn", None)
        if conn is not None:
            try:
                conn.close()
            except Exception:  # noqa: BLE001 - interpreter shutdown
                pass

    # ------------------------------------------------------------------ audit

    def _append(self, conn: sqlite3.Connection, event: str, **fields: Any) -> dict[str, Any]:
        last = conn.execute("SELECT seq, hash FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
        prev_hash = last["hash"] if last else GENESIS
        row = {k: None for k in _HASHED}
        row.update(fields)
        row["seq"] = (last["seq"] + 1) if last else 1
        row["event"] = event
        row["ts"] = fields.get("ts", time.time())
        row["data"] = canonical(fields.get("data") or {})
        row["hash"] = _row_hash(prev_hash, row)
        row["prev_hash"] = prev_hash
        cols = list(_HASHED) + ["prev_hash", "hash"]
        conn.execute(
            f"INSERT INTO audit({','.join(cols)}) VALUES({','.join('?' * len(cols))})",
            [row[c] for c in cols],
        )
        return row

    def append(self, event: str, **fields: Any) -> dict[str, Any]:
        with self._write() as conn:
            return self._append(conn, event, **fields)

    def audit(
        self,
        *,
        agent: str | None = None,
        action: str | None = None,
        effect: str | None = None,
        event: str | None = None,
        since: float | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        sql = "SELECT * FROM audit WHERE 1=1"
        params: list[Any] = []
        for col, val in (("agent", agent), ("effect", effect), ("event", event)):
            if val:
                sql += f" AND {col} = ?"
                params.append(val)
        if action:
            sql += " AND action GLOB ?"
            params.append(action)
        if since is not None:
            sql += " AND ts >= ?"
            params.append(since)
        sql += " ORDER BY seq DESC LIMIT ?"
        params.append(max(1, min(int(limit), 1000)))
        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["data"] = json.loads(d["data"])
            out.append(d)
        return out

    def verify_audit(self) -> dict[str, Any]:
        """Recompute the hash chain. Detects edited, inserted, reordered or deleted rows.

        Truncating the newest rows cannot be detected from the file alone; compare
        ``head`` with a copy you keep elsewhere (e.g. shipped to your log system).
        """
        prev = GENESIS
        expected_seq = 1
        count = 0
        with self._lock:
            cur = self._conn.execute("SELECT * FROM audit ORDER BY seq")
            for r in cur:
                row = dict(r)
                count += 1
                if row["seq"] != expected_seq:
                    return {
                        "ok": False,
                        "rows": count,
                        "first_bad_seq": expected_seq,
                        "problem": f"row {expected_seq} is missing (next row is {row['seq']})",
                    }
                if row["prev_hash"] != prev:
                    return {
                        "ok": False,
                        "rows": count,
                        "first_bad_seq": row["seq"],
                        "problem": "prev_hash does not link to the previous row",
                    }
                if _row_hash(prev, row) != row["hash"]:
                    return {
                        "ok": False,
                        "rows": count,
                        "first_bad_seq": row["seq"],
                        "problem": "row content does not match its hash (edited)",
                    }
                prev = row["hash"]
                expected_seq += 1
        return {"ok": True, "rows": count, "head": {"seq": expected_seq - 1, "hash": prev}}

    def stats(self, since: float | None = None) -> dict[str, Any]:
        where, params = ("WHERE event='decision'", [])
        if since is not None:
            where += " AND ts >= ?"
            params.append(since)
        with self._lock:
            by_effect = {
                r["effect"]: r["n"]
                for r in self._conn.execute(
                    f"SELECT effect, COUNT(*) n FROM audit {where} GROUP BY effect", params
                )
            }
            top_denied = [
                dict(r)
                for r in self._conn.execute(
                    f"SELECT agent, action, COUNT(*) n FROM audit {where} AND effect='deny' "
                    "GROUP BY agent, action ORDER BY n DESC LIMIT 10",
                    params,
                )
            ]
            top_rules = [
                dict(r)
                for r in self._conn.execute(
                    f"SELECT rule_id, effect, COUNT(*) n FROM audit {where} "
                    "GROUP BY rule_id, effect ORDER BY n DESC LIMIT 10",
                    params,
                )
            ]
            pending = self._conn.execute(
                "SELECT COUNT(*) FROM approvals WHERE status='pending' AND expires_at > ?",
                (time.time(),),
            ).fetchone()[0]
        total = sum(by_effect.values())
        return {
            "decisions": total,
            "by_effect": by_effect,
            "deny_rate": round(by_effect.get("deny", 0) / total, 3) if total else 0.0,
            "top_denied": top_denied,
            "top_rules": top_rules,
            "pending_approvals": pending,
        }

    # ------------------------------------------------------------------ approvals

    @staticmethod
    def _to_request(row: sqlite3.Row, now: float) -> ApprovalRequest:
        d = dict(row)
        status = d["status"]
        if status in ("pending", "approved") and d["expires_at"] <= now:
            status = "expired"
        return ApprovalRequest(
            id=d["id"],
            status=status,
            agent=d["agent"],
            action=d["action"],
            resource=d["resource"],
            args=json.loads(d["args"]),
            reason=d["reason"] or "",
            rule_id=d["rule_id"],
            created_at=d["created_at"],
            expires_at=d["expires_at"],
            fingerprint=d["fingerprint"],
            decided_by=d["decided_by"],
            decided_at=d["decided_at"],
            note=d["note"],
            used_at=d["used_at"],
        )

    def get_approval(self, approval_id: str, now: float | None = None) -> ApprovalRequest | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM approvals WHERE id = ?", (approval_id,)
            ).fetchone()
        return self._to_request(row, now if now is not None else time.time()) if row else None

    def find_open_approval(self, fp: str, now: float) -> ApprovalRequest | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM approvals WHERE fingerprint = ? AND status = 'pending' "
                "AND expires_at > ? ORDER BY created_at DESC LIMIT 1",
                (fp, now),
            ).fetchone()
        return self._to_request(row, now) if row else None

    def create_approval(
        self,
        *,
        agent: str,
        action: str,
        resource: str,
        args_redacted: dict[str, Any],
        fp: str,
        reason: str,
        rule_id: str | None,
        ttl: float,
        now: float,
    ) -> ApprovalRequest:
        aid = "apr_" + uuid.uuid4().hex[:20]
        with self._write() as conn:
            conn.execute(
                "INSERT INTO approvals(id, created_at, expires_at, status, agent, action, "
                "resource, fingerprint, args, reason, rule_id) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (
                    aid,
                    now,
                    now + ttl,
                    "pending",
                    agent,
                    action,
                    resource,
                    fp,
                    canonical(args_redacted),
                    reason,
                    rule_id,
                ),
            )
            self._append(
                conn,
                "approval_requested",
                ts=now,
                approval_id=aid,
                agent=agent,
                action=action,
                resource=resource,
                rule_id=rule_id,
                reason=reason,
                data={"args": args_redacted, "expires_at": now + ttl},
            )
        req = self.get_approval(aid, now)
        assert req is not None
        return req

    def decide_approval(
        self, approval_id: str, *, approve: bool, by: str, note: str = "", now: float
    ) -> ApprovalRequest:
        status = "approved" if approve else "rejected"
        with self._write() as conn:
            row = conn.execute("SELECT * FROM approvals WHERE id = ?", (approval_id,)).fetchone()
            if row is None:
                raise KeyError(f"no approval request {approval_id!r}")
            current = self._to_request(row, now)
            if current.status != "pending":
                raise ValueError(f"approval {approval_id} is {current.status}, not pending")
            conn.execute(
                "UPDATE approvals SET status=?, decided_by=?, decided_at=?, note=? WHERE id=?",
                (status, by, now, note, approval_id),
            )
            self._append(
                conn,
                f"approval_{status}",
                ts=now,
                approval_id=approval_id,
                agent=current.agent,
                action=current.action,
                resource=current.resource,
                rule_id=current.rule_id,
                actor=by,
                reason=note,
            )
        req = self.get_approval(approval_id, now)
        assert req is not None
        return req

    def consume_approval(self, approval_id: str, fp: str, now: float) -> bool:
        """Atomically mark an approved request as used. True only once."""
        with self._write() as conn:
            cur = conn.execute(
                "UPDATE approvals SET status='used', used_at=? WHERE id=? AND status='approved' "
                "AND fingerprint=? AND expires_at > ?",
                (now, approval_id, fp, now),
            )
            return cur.rowcount == 1

    def list_approvals(
        self, status: str | None = "pending", limit: int = 50, now: float | None = None
    ) -> list[ApprovalRequest]:
        now = time.time() if now is None else now
        sql = "SELECT * FROM approvals"
        params: list[Any] = []
        if status == "pending":
            sql += " WHERE status='pending' AND expires_at > ?"
            params.append(now)
        elif status == "expired":
            sql += " WHERE status IN ('pending','approved') AND expires_at <= ?"
            params.append(now)
        elif status:
            sql += " WHERE status = ?"
            params.append(status)
        sql += " ORDER BY created_at DESC LIMIT ?"
        params.append(max(1, min(int(limit), 500)))
        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
        return [self._to_request(r, now) for r in rows]
