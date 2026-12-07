from __future__ import annotations

import asyncio
import sqlite3
import threading

import pytest

from agentguard_policy import (
    AgentGuardError,
    ApprovalRequired,
    Effect,
    Guard,
    PermissionDenied,
    PolicyError,
)

from .conftest import SUPPORT_POLICY

REFUND = "payments.refund"


def refund(g: Guard, amount, *, agent="support-bot", order="o-1", approval_id=None, **kw):
    return g.check(agent, REFUND, order, {"amount": amount}, approval_id=approval_id, **kw)


# --------------------------------------------------------------------------- basics


def test_check_returns_decisions_and_audits(support_guard: Guard):
    g = support_guard
    assert g.check("support-bot", "kb.search").allowed
    d = g.check("support-bot", "db.read", "payment_cards")
    assert d.denied and d.rule_id == "no-sensitive-tables"
    assert d.reason == "sensitive tables are off-limits to agents"
    assert d.roles == ("support",)
    d = g.check("support-bot", "shell.exec")
    assert d.denied and d.rule_id is None and "no rule matched" in d.reason
    rows = g.store.audit(limit=10)
    assert [r["effect"] for r in rows] == ["deny", "deny", "allow"]
    assert g.verify_audit()["ok"]


def test_dry_run_has_no_side_effects(support_guard: Guard):
    g = support_guard
    for _ in range(10):
        assert refund(g, 10, dry_run=True).allowed
    d = refund(g, 500, dry_run=True)
    assert d.needs_approval and d.approval_id is None
    assert g.store.audit() == []
    assert g.pending_approvals() == []
    assert refund(g, 10).allowed  # quota untouched


def test_invalid_input():
    g = Guard({}, db=":memory:")
    with pytest.raises(AgentGuardError):
        g.check("", "a")
    with pytest.raises(AgentGuardError):
        g.check("a", "")


def test_decision_to_dict(support_guard: Guard):
    d = support_guard.check("support-bot", "kb.read").to_dict()
    assert d["effect"] == "allow" and d["allowed"] is True and d["rule_id"] == "read-knowledge-base"


# --------------------------------------------------------------------------- rate limits


def test_rate_limit_window(support_guard: Guard, clock):
    g = support_guard
    assert all(refund(g, 10, order=f"o{i}").allowed for i in range(3))
    d = refund(g, 10)
    assert d.denied and d.rule_id == "small-refunds" and "rate limit" in d.reason
    assert refund(g, 10, agent="support-bot-2").allowed  # per agent
    clock.advance(3599)
    assert refund(g, 10).denied
    clock.advance(2)
    assert refund(g, 10).allowed


@pytest.mark.parametrize(
    "per, same_bucket",
    [
        ("global", [("a", "x", "r1"), ("b", "y", "r2")]),
        ("agent", [("a", "x", "r1"), ("a", "y", "r2")]),
        ("agent_action", [("a", "x", "r1"), ("a", "x", "r2")]),
        ("agent_action_resource", [("a", "x", "r1"), ("a", "x", "r1")]),
    ],
)
def test_rate_limit_keys(per, same_bucket):
    g = Guard(
        {
            "rules": [
                {
                    "id": "r",
                    "effect": "allow",
                    "actions": "*",
                    "rate_limit": {"max": 1, "per_seconds": 60, "per": per},
                }
            ]
        },
        db=":memory:",
    )
    first, second = same_bucket
    assert g.check(*first).allowed
    assert g.check(*second).denied


def test_rejected_call_does_not_use_other_rules_quota():
    g = Guard(
        {
            "rules": [
                {
                    "id": "wide",
                    "effect": "allow",
                    "actions": "*",
                    "rate_limit": {"max": 5, "per_seconds": 60},
                },
                {
                    "id": "narrow",
                    "effect": "allow",
                    "actions": "send",
                    "rate_limit": {"max": 1, "per_seconds": 60},
                },
            ]
        },
        db=":memory:",
    )
    assert g.check("a", "send").allowed  # wide 1/5, narrow 1/1
    assert g.check("a", "send").denied  # narrow full -> wide not consumed
    for _ in range(4):
        assert g.check("a", "read").allowed  # wide 5/5
    assert g.check("a", "read").denied


def test_rate_limit_is_exact_under_threads():
    g = Guard(
        {
            "rules": [
                {"effect": "allow", "actions": "*", "rate_limit": {"max": 50, "per_seconds": 60}}
            ]
        },
        db=":memory:",
        audit=False,
    )
    results: list[bool] = []
    lock = threading.Lock()

    def worker():
        for _ in range(20):
            ok = g.check("a", "x").allowed
            with lock:
                results.append(ok)

    threads = [threading.Thread(target=worker) for _ in range(10)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(results) == 200 and sum(results) == 50


# --------------------------------------------------------------------------- approvals


def test_approval_lifecycle(support_guard: Guard):
    g = support_guard
    d = refund(g, 480)
    assert d.needs_approval and d.approval_id.startswith("apr_")
    assert refund(g, 480).approval_id == d.approval_id  # deduplicated while pending
    [pending] = g.pending_approvals()
    assert pending.args == {"amount": 480} and pending.rule_id == "large-refunds-need-a-human"
    # still pending -> waiting
    assert refund(g, 480, approval_id=d.approval_id).needs_approval
    g.approve(d.approval_id, by="alice", note="double charge")
    ok = refund(g, 480, approval_id=d.approval_id)
    assert ok.allowed and ok.reason == "approved by alice"
    # single use
    again = refund(g, 480, approval_id=d.approval_id)
    assert again.needs_approval and again.approval_id != d.approval_id
    assert g.store.get_approval(d.approval_id).status == "used"
    events = [r["event"] for r in reversed(g.store.audit(limit=100))]
    assert events.count("approval_requested") == 2 and "approval_approved" in events
    assert g.verify_audit()["ok"]


def test_approval_is_bound_to_the_exact_call(support_guard: Guard):
    g = support_guard
    aid = refund(g, 100).approval_id
    g.approve(aid, by="alice")
    for other in (
        dict(amount=10_000),
        dict(amount=100, order="o-other"),
        dict(amount=100, agent="support-bot-2"),
    ):
        amount = other.pop("amount")
        d = refund(g, amount, approval_id=aid, **other)
        assert not d.allowed and d.approval_id != aid
    assert refund(g, 100, approval_id=aid).allowed


def test_rejected_approval_denies(support_guard: Guard):
    g = support_guard
    aid = refund(g, 99).approval_id
    g.reject(aid, by="bob", note="fraud")
    d = refund(g, 99, approval_id=aid)
    assert d.denied and d.reason == "approval rejected by bob: fraud"
    with pytest.raises(ValueError, match="rejected"):
        g.approve(aid, by="alice")


def test_approval_expiry(support_guard: Guard, clock):
    g = support_guard
    aid = refund(g, 99).approval_id
    clock.advance(1801)
    assert g.store.get_approval(aid, clock()).status == "expired"
    with pytest.raises(ValueError, match="expired"):
        g.approve(aid, by="alice")
    d = refund(g, 99, approval_id=aid)
    assert d.needs_approval and d.approval_id != aid
    # approved but used too late
    aid2 = d.approval_id
    g.approve(aid2, by="alice")
    clock.advance(1801)
    assert refund(g, 99, approval_id=aid2).approval_id not in (aid, aid2)


def test_deny_rule_beats_an_approval():
    g = Guard(
        {"rules": [{"id": "ask", "effect": "require_approval", "actions": "pay"}]},
        db=":memory:",
    )
    aid = g.check("a", "pay", args={"n": 1}).approval_id
    g.approve(aid, by="h")
    g.reload(
        {
            "rules": [
                {"id": "ask", "effect": "require_approval", "actions": "pay"},
                {"id": "stop", "effect": "deny", "actions": "pay"},
            ]
        }
    )
    assert g.check("a", "pay", args={"n": 1}, approval_id=aid).denied


def test_unknown_approval_id_creates_a_new_request(support_guard: Guard):
    d = refund(support_guard, 99, approval_id="apr_does_not_exist")
    assert d.needs_approval and d.approval_id != "apr_does_not_exist"


def test_approve_requires_identity_and_known_id(support_guard: Guard):
    g = support_guard
    aid = refund(g, 99).approval_id
    with pytest.raises(AgentGuardError):
        g.approve(aid, by="")
    with pytest.raises(AgentGuardError):
        g.reject(aid, by="")
    with pytest.raises(KeyError):
        g.approve("apr_nope", by="alice")


def test_approvals_store_redacted_args(support_guard: Guard):
    d = support_guard.check(
        "support-bot",
        "email.send",
        "",
        {"to": "x@evil.org", "api_key": "sk-abcdefghijklmnopqrstuvwxyz", "body": "hi"},
    )
    assert d.needs_approval
    [a] = support_guard.pending_approvals()
    assert a.args["api_key"] == "[REDACTED]" and a.args["body"] == "hi"


# --------------------------------------------------------------------------- enforce / protect


def test_enforce_raises(support_guard: Guard):
    g = support_guard
    assert g.enforce("support-bot", "kb.search").allowed
    with pytest.raises(PermissionDenied) as e:
        g.enforce("support-bot", "account.delete", "c-1")
    assert e.value.decision.rule_id == "never-delete-accounts"
    assert "'support-bot' may not 'account.delete' on 'c-1'" in str(e.value)
    with pytest.raises(ApprovalRequired) as e2:
        g.enforce("support-bot", REFUND, "o-1", {"amount": 70})
    assert e2.value.approval_id
    assert isinstance(e2.value, PermissionError)


def test_protect_sync(support_guard: Guard):
    g = support_guard
    calls = []

    @g.protect(REFUND, resource=lambda a: a["order_id"])
    def do_refund(order_id: str, amount: float, currency: str = "EUR"):
        calls.append((order_id, amount))
        return "done"

    assert do_refund.__agentguard_action__ == REFUND
    with g.acting_as("support-bot"):
        assert do_refund("o-1", 10) == "done"
        with pytest.raises(ApprovalRequired) as e:
            do_refund("o-2", amount=400)
        g.approve(e.value.approval_id, by="alice")
        assert do_refund("o-2", amount=400, _approval_id=e.value.approval_id) == "done"
    with pytest.raises(PermissionDenied):  # agent "default" has no role
        do_refund("o-3", 1)
    assert calls == [("o-1", 10), ("o-2", 400)]
    row = g.store.audit(limit=2)[1]
    assert row["data"]["args"] == {"order_id": "o-2", "amount": 400, "currency": "EUR"}


def test_protect_bare_decorator_and_methods():
    g = Guard(
        {"rules": [{"effect": "allow", "agents": "bot", "actions": "tests.test_guard.*"}]},
        db=":memory:",
    )

    @g.protect
    def ping():
        return "pong"

    class Tools:
        @g.protect(agent="bot")
        def search(self, q):
            return q

    with pytest.raises(PermissionDenied):
        ping()
    with g.acting_as("bot"):
        assert ping() == "pong"
    assert Tools().search("x") == "x"
    assert g.store.audit(limit=1)[0]["data"]["args"] == {"q": "x"}


async def test_protect_async_with_async_approver(db, clock):
    seen = []

    async def approver(req):
        seen.append(req)
        await asyncio.sleep(0)
        return req.args["amount"] < 1000

    g = Guard(SUPPORT_POLICY, db=db, approver=approver, clock=clock)

    @g.protect(REFUND, agent="support-bot", context=lambda a: {"channel": "chat"})
    async def do_refund(amount):
        return amount

    assert await do_refund(10) == 10
    assert await do_refund(400) == 400
    with pytest.raises(PermissionDenied) as e:
        await do_refund(5000)
    assert "rejected by approver:approver" in e.value.decision.reason
    assert [r.args["amount"] for r in seen] == [400, 5000]
    assert g.store.audit(limit=1)[0]["data"]["context"] == {"channel": "chat"}
    g.close()


def test_sync_approver_and_deferring(db):
    answers = iter([True, None])
    g = Guard(SUPPORT_POLICY, db=db, approver=lambda r: next(answers))
    assert g.enforce("support-bot", REFUND, "o", {"amount": 60}).allowed
    with pytest.raises(ApprovalRequired):
        g.enforce("support-bot", REFUND, "o", {"amount": 61})


def test_async_approver_from_sync_code_is_an_error(db):
    async def approver(req):
        return True

    g = Guard(SUPPORT_POLICY, db=db, approver=approver)
    with pytest.raises(AgentGuardError, match="aenforce"):
        g.enforce("support-bot", REFUND, "o", {"amount": 60})


async def test_acting_as_is_isolated_per_task():
    g = Guard({"rules": [{"effect": "allow", "agents": "a", "actions": "x"}]}, db=":memory:")

    @g.protect("x")
    async def tool():
        await asyncio.sleep(0.01)
        return True

    async def run(agent):
        with g.acting_as(agent):
            try:
                return await tool()
            except PermissionDenied:
                return False

    assert await asyncio.gather(run("a"), run("b"), run("a")) == [True, False, True]


# --------------------------------------------------------------------------- robustness


def test_on_decision_callback_errors_are_swallowed(caplog):
    seen = []

    def cb(d):
        seen.append(d.effect)
        raise RuntimeError("boom")

    g = Guard({"rules": [{"effect": "allow", "actions": "a"}]}, db=":memory:", on_decision=cb)
    assert g.check("x", "a").allowed
    assert seen == [Effect.ALLOW]
    assert "on_decision callback failed" in caplog.text


class BrokenStore:
    def __getattr__(self, name):
        def fail(*a, **k):
            raise sqlite3.OperationalError("disk I/O error")

        return fail


def test_fail_closed_when_storage_breaks():
    g = Guard(
        {
            "rules": [
                {"effect": "allow", "actions": "a"},
                {"effect": "require_approval", "actions": "b"},
            ]
        },
        db=":memory:",
    )
    g.store = BrokenStore()  # type: ignore[assignment]
    d = g.check("x", "a")
    assert d.denied and "audit log unavailable" in d.reason
    d = g.check("x", "b")
    assert d.denied and "storage unavailable" in d.reason


def test_fail_open_is_opt_in():
    g = Guard(
        {
            "rules": [
                {"effect": "allow", "actions": "a"},
                {"effect": "require_approval", "actions": "b"},
            ]
        },
        db=":memory:",
        fail_closed=False,
    )
    g.store = BrokenStore()  # type: ignore[assignment]
    assert g.check("x", "a").allowed
    with pytest.raises(sqlite3.OperationalError):
        g.check("x", "b")


def test_audit_can_be_disabled():
    g = Guard({"rules": [{"effect": "allow", "actions": "a"}]}, db=":memory:", audit=False)
    g.check("x", "a")
    g.reload({})
    assert g.store.audit() == []


def test_reload_validates_before_swapping(support_guard: Guard):
    g = support_guard
    with pytest.raises(PolicyError):
        g.reload({"rules": [{"effect": "allow"}]})
    assert g.policy.name == "support-agent"
    g.reload({"name": "lockdown", "rules": []})
    assert g.check("support-bot", "kb.search").denied
    assert g.store.audit(event="policy_reloaded")[0]["data"]["name"] == "lockdown"


def test_explain(support_guard: Guard):
    out = support_guard.explain("support-bot", REFUND, "o-1", {"amount": 70})
    assert out["decision"] == "require_approval"
    assert out["deciding_rule"] == "large-refunds-need-a-human"
    assert out["agent_roles"] == ["support"]
    matched = [r["id"] for r in out["rules"] if r["matched"]]
    assert matched == ["large-refunds-need-a-human"]
    assert support_guard.store.audit() == []


def test_context_manager_closes(db):
    with Guard({}, db=db) as g:
        g.check("a", "b")
    with pytest.raises(sqlite3.ProgrammingError):
        g.store.audit()


def test_default_db_from_env(tmp_path, monkeypatch):
    path = tmp_path / "nested" / "g.db"
    monkeypatch.setenv("AGENTGUARD_DB", str(path))
    with Guard({}) as g:
        g.check("a", "b")
    assert path.exists()
