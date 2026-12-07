"""The Guard: decides, enforces and audits what an agent may do."""

from __future__ import annotations

import contextvars
import functools
import inspect
import logging
import os
import sqlite3
import threading
import time
from collections.abc import Awaitable, Callable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import replace
from typing import Any, TypeVar, overload

from .decision import Decision, Effect, Request
from .errors import AgentGuardError, ApprovalRequired, PermissionDenied
from .policy import Policy, load_policy
from .ratelimit import RateLimiter
from .redaction import Redactor
from .store import ApprovalRequest, GuardStore, fingerprint

log = logging.getLogger("agentguard")

F = TypeVar("F", bound=Callable[..., Any])
Approver = Callable[[ApprovalRequest], "bool | None | Awaitable[bool | None]"]

_current_agent: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "agentguard_agent", default=None
)

APPROVAL_KWARG = "_approval_id"


class Guard:
    """Policy enforcement point for AI agent actions.

    >>> guard = Guard({"rules": [{"effect": "allow", "actions": "web.search"}]}, db=":memory:")
    >>> guard.check(agent="researcher", action="web.search").allowed
    True
    >>> guard.check(agent="researcher", action="email.send").effect.value
    'deny'

    Args:
        policy: a :class:`Policy`, a dict, or a path to a .toml/.json/.yaml policy file.
        db: SQLite file for the audit log and approvals. ``None`` uses ``$AGENTGUARD_DB``
            or ``~/.agentguard/guard.db``; ``":memory:"`` keeps everything in memory.
        audit: write every decision to the tamper-evident audit log.
        redact: mask secret-looking keys/values before they are stored.
        approver: optional callback used by :meth:`enforce` / :func:`protect` when a rule
            requires approval. Return True to approve, False to reject, None to defer.
        on_decision: optional callback receiving every :class:`Decision` (e.g. to add it
            to a tracing span). Exceptions in it are logged, never raised.
        fail_closed: if storage fails, deny instead of allowing without an audit record.
    """

    def __init__(
        self,
        policy: Policy | Mapping[str, Any] | str | os.PathLike[str],
        *,
        db: str | os.PathLike[str] | None = None,
        audit: bool = True,
        redact: bool = True,
        approver: Approver | None = None,
        on_decision: Callable[[Decision], None] | None = None,
        fail_closed: bool = True,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._policy = load_policy(policy)
        self._policy_lock = threading.Lock()
        self.store = GuardStore(db)
        self.audit_enabled = audit
        self.redactor = Redactor(enabled=redact)
        self.approver = approver
        self.on_decision = on_decision
        self.fail_closed = fail_closed
        self._clock = clock
        self.rate_limiter = RateLimiter(clock)

    # ------------------------------------------------------------------ policy

    @property
    def policy(self) -> Policy:
        return self._policy

    def reload(self, policy: Policy | Mapping[str, Any] | str | os.PathLike[str]) -> Policy:
        """Swap the policy atomically. The new policy is fully validated first."""
        new = load_policy(policy)
        with self._policy_lock:
            self._policy = new
        self._record("policy_reloaded", data={"name": new.name, "rules": len(new.rules)})
        return new

    # ------------------------------------------------------------------ agent identity

    @contextmanager
    def acting_as(self, agent: str) -> Iterator[None]:
        """Set the agent identity for :func:`protect`-ed calls inside this block."""
        token = _current_agent.set(agent)
        try:
            yield
        finally:
            _current_agent.reset(token)

    # ------------------------------------------------------------------ decisions

    def check(
        self,
        agent: str,
        action: str,
        resource: str = "",
        args: Mapping[str, Any] | None = None,
        context: Mapping[str, Any] | None = None,
        *,
        approval_id: str | None = None,
        dry_run: bool = False,
    ) -> Decision:
        """Decide one request. Never raises for policy outcomes; see :meth:`enforce`.

        ``dry_run=True`` evaluates without writing audit records, using rate-limit
        quota or creating approval requests.
        """
        if not isinstance(agent, str) or not agent:
            raise AgentGuardError("agent must be a non-empty string")
        if not isinstance(action, str) or not action:
            raise AgentGuardError("action must be a non-empty string")
        req = Request(
            agent=agent,
            action=action,
            resource=resource or "",
            args=dict(args or {}),
            context=dict(context or {}),
        )
        try:
            decision = self._decide(req, approval_id=approval_id, dry_run=dry_run)
        except sqlite3.Error as e:
            if not self.fail_closed:
                raise
            log.error("agentguard storage error, failing closed: %s", e)
            decision = Decision(
                effect=Effect.DENY, reason=f"guard storage unavailable ({e})", request=req
            )
            self._notify(decision)
            return decision
        if not dry_run:
            decision = self._audit_decision(decision)
            self._notify(decision)
        return decision

    def _decide(self, req: Request, *, approval_id: str | None, dry_run: bool) -> Decision:
        policy = self._policy
        ev = policy.evaluate(req)
        rule_id = ev.rule.id if ev.rule else None

        if ev.effect is Effect.ALLOW:
            limited = self.rate_limiter.check_and_record(ev.matched, req, record=not dry_run)
            if limited is not None:
                rl = limited.rate_limit
                assert rl is not None
                return Decision(
                    effect=Effect.DENY,
                    reason=(
                        f"rate limit of rule {limited.id!r} exceeded: "
                        f"max {rl.max} per {rl.per_seconds:g}s per {rl.per}"
                    ),
                    request=req,
                    rule_id=limited.id,
                    roles=ev.roles,
                )
            return Decision(Effect.ALLOW, ev.reason, req, rule_id=rule_id, roles=ev.roles)

        if ev.effect is Effect.DENY:
            return Decision(Effect.DENY, ev.reason, req, rule_id=rule_id, roles=ev.roles)

        # REQUIRE_APPROVAL
        now = self._clock()
        redacted = self.redactor(req.args)
        fp = fingerprint(req.agent, req.action, req.resource, req.args)
        if approval_id:
            existing = self.store.get_approval(approval_id, now)
            if existing is not None and existing.fingerprint == fp:
                if existing.status == "approved":
                    if dry_run or self.store.consume_approval(approval_id, fp, now):
                        return Decision(
                            Effect.ALLOW,
                            f"approved by {existing.decided_by}",
                            req,
                            rule_id=rule_id,
                            approval_id=approval_id,
                            roles=ev.roles,
                        )
                    existing = self.store.get_approval(approval_id, now)
                if existing is not None and existing.status == "rejected":
                    note = f": {existing.note}" if existing.note else ""
                    return Decision(
                        Effect.DENY,
                        f"approval rejected by {existing.decided_by}{note}",
                        req,
                        rule_id=rule_id,
                        approval_id=approval_id,
                        roles=ev.roles,
                    )
                if existing is not None and existing.status == "pending":
                    return Decision(
                        Effect.REQUIRE_APPROVAL,
                        f"waiting for approval ({ev.reason})",
                        req,
                        rule_id=rule_id,
                        approval_id=approval_id,
                        roles=ev.roles,
                    )
            # unknown, used, expired or bound to a different call: fall through to a new one
        if dry_run:
            return Decision(
                Effect.REQUIRE_APPROVAL, ev.reason, req, rule_id=rule_id, roles=ev.roles
            )
        open_req = self.store.find_open_approval(fp, now)
        if open_req is None:
            open_req = self.store.create_approval(
                agent=req.agent,
                action=req.action,
                resource=req.resource,
                args_redacted=redacted,
                fp=fp,
                reason=ev.reason,
                rule_id=rule_id,
                ttl=self._policy.approval_ttl_seconds,
                now=now,
            )
        return Decision(
            Effect.REQUIRE_APPROVAL,
            ev.reason,
            req,
            rule_id=rule_id,
            approval_id=open_req.id,
            roles=ev.roles,
        )

    def explain(
        self,
        agent: str,
        action: str,
        resource: str = "",
        args: Mapping[str, Any] | None = None,
        context: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Show, rule by rule, why a request would be allowed or denied (no side effects)."""
        req = Request(agent, action, resource or "", dict(args or {}), dict(context or {}))
        ev = self._policy.evaluate(req)
        decision = self.check(agent, action, resource, args, context, dry_run=True)
        return {
            "decision": decision.effect.value,
            "reason": decision.reason,
            "deciding_rule": decision.rule_id,
            "agent_roles": list(ev.roles),
            "precedence": "deny > require_approval > allow; no match -> "
            + self._policy.default.value,
            "rules": [
                {"id": t.rule.id, "effect": t.rule.effect.value, "matched": t.matched, "why": t.why}
                for t in ev.traces
            ],
        }

    # ------------------------------------------------------------------ enforcement

    def enforce(
        self,
        agent: str,
        action: str,
        resource: str = "",
        args: Mapping[str, Any] | None = None,
        context: Mapping[str, Any] | None = None,
        *,
        approval_id: str | None = None,
    ) -> Decision:
        """Like :meth:`check` but raises :class:`PermissionDenied` / :class:`ApprovalRequired`.

        If an ``approver`` is configured it is asked synchronously when approval is needed.
        """
        d = self.check(agent, action, resource, args, context, approval_id=approval_id)
        if d.needs_approval and self.approver is not None:
            answer = self.approver(self._approval(d))
            if inspect.isawaitable(answer):
                close = getattr(answer, "close", None)
                if close:
                    close()
                raise AgentGuardError("async approver used from sync code; use aenforce()")
            d = self._apply_answer(d, answer, agent, action, resource, args, context)
        return self._raise_unless_allowed(d)

    async def aenforce(
        self,
        agent: str,
        action: str,
        resource: str = "",
        args: Mapping[str, Any] | None = None,
        context: Mapping[str, Any] | None = None,
        *,
        approval_id: str | None = None,
    ) -> Decision:
        """Async :meth:`enforce`; the approver may be sync or async."""
        d = self.check(agent, action, resource, args, context, approval_id=approval_id)
        if d.needs_approval and self.approver is not None:
            answer = self.approver(self._approval(d))
            if inspect.isawaitable(answer):
                answer = await answer
            d = self._apply_answer(d, answer, agent, action, resource, args, context)
        return self._raise_unless_allowed(d)

    def _approval(self, d: Decision) -> ApprovalRequest:
        assert d.approval_id
        req = self.store.get_approval(d.approval_id)
        assert req is not None
        return req

    def _apply_answer(self, d, answer, agent, action, resource, args, context) -> Decision:
        if answer is None:
            return d
        by = f"approver:{getattr(self.approver, '__name__', 'callback')}"
        assert d.approval_id
        if answer:
            self.approve(d.approval_id, by=by)
        else:
            self.reject(d.approval_id, by=by)
        return self.check(agent, action, resource, args, context, approval_id=d.approval_id)

    @staticmethod
    def _raise_unless_allowed(d: Decision) -> Decision:
        if d.allowed:
            return d
        if d.needs_approval:
            raise ApprovalRequired(d)
        raise PermissionDenied(d)

    # ------------------------------------------------------------------ approvals

    def approve(self, approval_id: str, *, by: str, note: str = "") -> ApprovalRequest:
        """Approve a pending request (a human, a CLI, or a review UI calls this)."""
        if not by:
            raise AgentGuardError("approvals must say who approved (by=...)")
        return self.store.decide_approval(
            approval_id, approve=True, by=by, note=note, now=self._clock()
        )

    def reject(self, approval_id: str, *, by: str, note: str = "") -> ApprovalRequest:
        if not by:
            raise AgentGuardError("rejections must say who rejected (by=...)")
        return self.store.decide_approval(
            approval_id, approve=False, by=by, note=note, now=self._clock()
        )

    def pending_approvals(self, limit: int = 50) -> list[ApprovalRequest]:
        return self.store.list_approvals("pending", limit, now=self._clock())

    # ------------------------------------------------------------------ decorator

    @overload
    def protect(self, action: F) -> F: ...
    @overload
    def protect(
        self,
        action: str | None = None,
        *,
        resource: str | Callable[[dict[str, Any]], str] | None = None,
        agent: str | Callable[[dict[str, Any]], str] | None = None,
        context: Callable[[dict[str, Any]], Mapping[str, Any]] | None = None,
    ) -> Callable[[F], F]: ...

    def protect(self, action=None, *, resource=None, agent=None, context=None):  # type: ignore[no-untyped-def]
        """Guard a tool function (sync or async).

        The call's bound arguments become ``args`` for policy conditions. The agent is
        ``agent`` if given, else the one set with :meth:`acting_as`, else ``"default"``.
        Pass ``_approval_id=...`` to retry a call after a human approved it.

        >>> @guard.protect("payments.refund", resource=lambda a: a["order_id"])
        ... def refund(order_id: str, amount: float): ...
        """
        if callable(action) and resource is None and agent is None and context is None:
            return self.protect()(action)

        def decorate(fn: F) -> F:
            act = action or f"{fn.__module__}.{fn.__qualname__}"
            sig = inspect.signature(fn)

            def prepare(a: tuple, kw: dict) -> tuple[str, str, dict, dict, str | None]:
                approval_id = kw.pop(APPROVAL_KWARG, None)
                bound = sig.bind(*a, **kw)
                bound.apply_defaults()
                call_args = {k: v for k, v in bound.arguments.items() if k not in ("self", "cls")}
                who = agent(call_args) if callable(agent) else agent
                who = who or _current_agent.get() or "default"
                res = resource(call_args) if callable(resource) else (resource or "")
                ctx = dict(context(call_args)) if context else {}
                return who, str(res), call_args, ctx, approval_id

            if inspect.iscoroutinefunction(fn):

                @functools.wraps(fn)
                async def async_wrapper(*a, **kw):
                    who, res, call_args, ctx, aid = prepare(a, kw)
                    await self.aenforce(who, act, res, call_args, ctx, approval_id=aid)
                    return await fn(*a, **kw)

                async_wrapper.__agentguard_action__ = act  # type: ignore[attr-defined]
                return async_wrapper  # type: ignore[return-value]

            @functools.wraps(fn)
            def wrapper(*a, **kw):
                who, res, call_args, ctx, aid = prepare(a, kw)
                self.enforce(who, act, res, call_args, ctx, approval_id=aid)
                return fn(*a, **kw)

            wrapper.__agentguard_action__ = act  # type: ignore[attr-defined]
            return wrapper  # type: ignore[return-value]

        return decorate

    # ------------------------------------------------------------------ audit

    def _audit_decision(self, d: Decision) -> Decision:
        if not self.audit_enabled:
            return d
        try:
            self.store.append(
                "decision",
                ts=d.timestamp,
                decision_id=d.decision_id,
                approval_id=d.approval_id,
                agent=d.request.agent,
                action=d.request.action,
                resource=d.request.resource,
                effect=d.effect.value,
                rule_id=d.rule_id,
                reason=d.reason,
                data={
                    "args": self.redactor(d.request.args),
                    "context": self.redactor(d.request.context),
                    "roles": list(d.roles),
                    "policy": self._policy.name,
                },
            )
        except sqlite3.Error as e:  # decision already made; never crash the agent here
            log.error("agentguard could not write audit record: %s", e)
            if self.fail_closed and d.allowed:
                return replace(d, effect=Effect.DENY, reason=f"audit log unavailable ({e})")
        return d

    def _record(self, event: str, **fields: Any) -> None:
        if not self.audit_enabled:
            return
        try:
            self.store.append(event, **fields)
        except sqlite3.Error as e:
            log.error("agentguard could not write audit record: %s", e)

    def _notify(self, d: Decision) -> None:
        if self.on_decision is None:
            return
        try:
            self.on_decision(d)
        except Exception:  # noqa: BLE001 - user callback must never break enforcement
            log.exception("agentguard on_decision callback failed")

    def verify_audit(self) -> dict[str, Any]:
        return self.store.verify_audit()

    def close(self) -> None:
        self.store.close()

    def __enter__(self) -> Guard:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()
