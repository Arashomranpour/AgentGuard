"""Decision types returned by the policy engine."""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Effect(str, Enum):
    """What the guard decided for one request.

    Precedence when several rules match: DENY > REQUIRE_APPROVAL > ALLOW.
    """

    ALLOW = "allow"
    DENY = "deny"
    REQUIRE_APPROVAL = "require_approval"

    @property
    def rank(self) -> int:
        return {"allow": 0, "require_approval": 1, "deny": 2}[self.value]

    def __str__(self) -> str:
        return self.value


@dataclass(frozen=True)
class Request:
    """One action an agent wants to take."""

    agent: str
    action: str
    resource: str = ""
    args: dict[str, Any] = field(default_factory=dict)
    context: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Decision:
    """The outcome of :meth:`Guard.check`."""

    effect: Effect
    reason: str
    request: Request
    rule_id: str | None = None
    approval_id: str | None = None
    roles: tuple[str, ...] = ()
    decision_id: str = field(default_factory=lambda: uuid.uuid4().hex)
    timestamp: float = field(default_factory=time.time)

    @property
    def allowed(self) -> bool:
        return self.effect is Effect.ALLOW

    @property
    def denied(self) -> bool:
        return self.effect is Effect.DENY

    @property
    def needs_approval(self) -> bool:
        return self.effect is Effect.REQUIRE_APPROVAL

    def to_dict(self) -> dict[str, Any]:
        return {
            "decision_id": self.decision_id,
            "effect": self.effect.value,
            "allowed": self.allowed,
            "reason": self.reason,
            "rule_id": self.rule_id,
            "approval_id": self.approval_id,
            "agent": self.request.agent,
            "roles": list(self.roles),
            "action": self.request.action,
            "resource": self.request.resource,
            "timestamp": self.timestamp,
        }
