"""AgentGuard: permissions, human approvals and a tamper-evident audit log for AI agents."""

from .decision import Decision, Effect, Request
from .errors import AgentGuardError, ApprovalRequired, PermissionDenied, PolicyError
from .guard import Guard
from .policy import Condition, Policy, RateLimit, Rule, load_policy
from .redaction import Redactor
from .store import ApprovalRequest, GuardStore

__version__ = "0.1.1"

__all__ = [
    "AgentGuardError",
    "ApprovalRequest",
    "ApprovalRequired",
    "Condition",
    "Decision",
    "Effect",
    "Guard",
    "GuardStore",
    "PermissionDenied",
    "Policy",
    "PolicyError",
    "RateLimit",
    "Redactor",
    "Request",
    "Rule",
    "__version__",
    "load_policy",
]
