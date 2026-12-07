"""Exceptions raised by AgentGuard."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .decision import Decision


class AgentGuardError(Exception):
    """Base class for all AgentGuard errors."""


class PolicyError(AgentGuardError, ValueError):
    """The policy is invalid. ``path`` points at the bad field, e.g. ``rules[2].effect``."""

    def __init__(self, message: str, path: str = "") -> None:
        self.path = path
        super().__init__(f"{path}: {message}" if path else message)


class PermissionDenied(AgentGuardError, PermissionError):
    """The guard denied the action."""

    def __init__(self, decision: Decision) -> None:
        self.decision = decision
        r = decision.request
        target = f" on {r.resource!r}" if r.resource else ""
        super().__init__(f"{r.agent!r} may not {r.action!r}{target}: {decision.reason}")


class ApprovalRequired(AgentGuardError, PermissionError):
    """The action needs a human approval first.

    Approve it with ``guard.approve(exc.approval_id, by=...)`` (or the CLI), then call
    again passing ``approval_id``.
    """

    def __init__(self, decision: Decision) -> None:
        self.decision = decision
        self.approval_id = decision.approval_id
        r = decision.request
        target = f" on {r.resource!r}" if r.resource else ""
        super().__init__(
            f"{r.agent!r} needs approval to {r.action!r}{target} "
            f"(approval_id={decision.approval_id}): {decision.reason}"
        )
