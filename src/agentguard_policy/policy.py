"""Policy model, loading/validation and pure (side-effect free) evaluation.

A policy is a list of rules. Each rule matches on agent, action, resource and
optional conditions on the call arguments, and has an effect: ``allow``, ``deny``
or ``require_approval``. When several rules match, the strictest wins
(deny > require_approval > allow). When none match, the policy default applies
(``deny`` unless configured otherwise).
"""

from __future__ import annotations

import json
import os
import re
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any

from .decision import Effect, Request
from .errors import PolicyError

if sys.version_info >= (3, 11):  # pragma: no cover - version dependent
    import tomllib
else:  # pragma: no cover - version dependent
    import tomli as tomllib

_MISSING = object()

OPERATORS = (
    "eq",
    "ne",
    "gt",
    "gte",
    "lt",
    "lte",
    "in",
    "not_in",
    "contains",
    "not_contains",
    "matches",
    "exists",
    "missing",
)
RATE_KEYS = ("agent", "agent_action", "agent_action_resource", "global")
_FIELD_ROOTS = ("agent", "action", "resource", "args", "context")


# --------------------------------------------------------------------------- model


@dataclass(frozen=True)
class Condition:
    field: str
    op: str
    value: Any = None

    def __str__(self) -> str:
        if self.op in ("exists", "missing"):
            return f"{self.field} {self.op}"
        return f"{self.field} {self.op} {self.value!r}"


@dataclass(frozen=True)
class RateLimit:
    max: int
    per_seconds: float
    per: str = "agent"


@dataclass(frozen=True)
class Rule:
    id: str
    effect: Effect
    actions: tuple[str, ...]
    agents: tuple[str, ...] = ("*",)
    resources: tuple[str, ...] = ("*",)
    when: tuple[Condition, ...] = ()
    reason: str = ""
    rate_limit: RateLimit | None = None
    description: str = ""


@dataclass(frozen=True)
class Policy:
    rules: tuple[Rule, ...]
    roles: Mapping[str, tuple[str, ...]] = field(default_factory=dict)
    default: Effect = Effect.DENY
    approval_ttl_seconds: float = 3600.0
    name: str = "policy"

    # ---- loading

    @classmethod
    def from_dict(cls, data: Mapping[str, Any], *, name: str = "policy") -> Policy:
        return _parse_policy(data, name=name)

    @classmethod
    def from_file(cls, path: str | os.PathLike[str]) -> Policy:
        p = Path(path)
        try:
            text = p.read_text(encoding="utf-8")
        except OSError as e:
            raise PolicyError(f"cannot read policy file: {e}") from e
        suffix = p.suffix.lower()
        try:
            if suffix == ".toml":
                data = tomllib.loads(text)
            elif suffix == ".json":
                data = json.loads(text)
            elif suffix in (".yaml", ".yml"):
                try:
                    import yaml
                except ImportError as e:  # pragma: no cover - optional dependency
                    raise PolicyError(
                        "YAML policies need PyYAML: pip install 'agentguard-policy[yaml]'"
                    ) from e
                data = yaml.safe_load(text)
            else:
                raise PolicyError(
                    f"unsupported policy file type {suffix!r} (use .toml/.json/.yaml)"
                )
        except PolicyError:
            raise
        except Exception as e:  # parse errors from the three formats
            raise PolicyError(f"cannot parse {p.name}: {e}") from e
        return _parse_policy(data, name=p.name)

    # ---- evaluation (pure)

    def roles_for(self, agent: str) -> tuple[str, ...]:
        return tuple(
            role
            for role, patterns in self.roles.items()
            if any(fnmatchcase(agent, p) for p in patterns)
        )

    def evaluate(self, request: Request) -> Evaluation:
        roles = self.roles_for(request.agent)
        traces = [_match_rule(rule, request, roles) for rule in self.rules]
        matched = [t.rule for t in traces if t.matched]
        if not matched:
            return Evaluation(
                effect=self.default,
                rule=None,
                matched=(),
                traces=tuple(traces),
                roles=roles,
                reason=f"no rule matched; policy default is {self.default.value}",
            )
        winner = max(matched, key=lambda r: r.effect.rank)  # first strictest (max is stable)
        reason = winner.reason or f"rule {winner.id!r} ({winner.effect.value})"
        return Evaluation(
            effect=winner.effect,
            rule=winner,
            matched=tuple(matched),
            traces=tuple(traces),
            roles=roles,
            reason=reason,
        )

    def lint(self) -> list[str]:
        """Return human-readable warnings about risky or dead parts of the policy."""
        warnings: list[str] = []
        role_refs: set[str] = set()
        for rule in self.rules:
            for a in rule.agents:
                if a.startswith("role:"):
                    role_refs.add(a[5:])
                    if a[5:] not in self.roles:
                        warnings.append(f"rule {rule.id!r}: unknown role {a[5:]!r} never matches")
            broad = "*" in rule.agents and "*" in rule.actions and "*" in rule.resources
            if rule.effect is Effect.ALLOW and broad and not rule.when:
                warnings.append(f"rule {rule.id!r}: allows every agent to do everything")
            if rule.rate_limit and rule.effect is not Effect.ALLOW:
                warnings.append(f"rule {rule.id!r}: rate_limit only applies to allow rules")
        for role in self.roles:
            if role not in role_refs:
                warnings.append(f"role {role!r} is defined but no rule uses it")
        if self.default is Effect.ALLOW:
            warnings.append("policy default is allow: unknown actions are permitted")
        return warnings


@dataclass(frozen=True)
class RuleTrace:
    rule: Rule
    matched: bool
    why: str


@dataclass(frozen=True)
class Evaluation:
    effect: Effect
    rule: Rule | None
    matched: tuple[Rule, ...]
    traces: tuple[RuleTrace, ...]
    roles: tuple[str, ...]
    reason: str


# --------------------------------------------------------------------------- matching


def _agent_matches(patterns: Sequence[str], agent: str, roles: Sequence[str]) -> bool:
    for p in patterns:
        if p.startswith("role:"):
            if p[5:] in roles:
                return True
        elif fnmatchcase(agent, p):
            return True
    return False


def _match_rule(rule: Rule, req: Request, roles: Sequence[str]) -> RuleTrace:
    if not _agent_matches(rule.agents, req.agent, roles):
        return RuleTrace(rule, False, f"agent {req.agent!r} not in {list(rule.agents)}")
    if not any(fnmatchcase(req.action, p) for p in rule.actions):
        return RuleTrace(rule, False, f"action {req.action!r} not in {list(rule.actions)}")
    if not any(fnmatchcase(req.resource, p) for p in rule.resources):
        return RuleTrace(rule, False, f"resource {req.resource!r} not in {list(rule.resources)}")
    for cond in rule.when:
        ok, detail = check_condition(cond, req)
        if not ok:
            return RuleTrace(rule, False, f"condition `{cond}` is false ({detail})")
    return RuleTrace(rule, True, "matched")


def resolve_field(path: str, req: Request) -> Any:
    head, _, rest = path.partition(".")
    if head == "args":
        value: Any = req.args
    elif head == "context":
        value = req.context
    elif head in ("agent", "action", "resource"):
        return getattr(req, head) if not rest else _MISSING
    else:
        return _MISSING
    if not rest:
        return value
    for part in rest.split("."):
        if isinstance(value, Mapping) and part in value:
            value = value[part]
        elif isinstance(value, (list, tuple)) and part.lstrip("-").isdigit():
            idx = int(part)
            if -len(value) <= idx < len(value):
                value = value[idx]
            else:
                return _MISSING
        else:
            return _MISSING
    return value


def check_condition(cond: Condition, req: Request) -> tuple[bool, str]:
    """Evaluate one condition. Never raises: a type mismatch makes it false."""
    actual = resolve_field(cond.field, req)
    if cond.op == "exists":
        return actual is not _MISSING, "present" if actual is not _MISSING else "missing"
    if cond.op == "missing":
        return actual is _MISSING, "missing" if actual is _MISSING else "present"
    if actual is _MISSING:
        return False, f"{cond.field} is missing"
    expected = cond.value
    try:
        if cond.op == "eq":
            ok = actual == expected
        elif cond.op == "ne":
            ok = actual != expected
        elif cond.op in ("gt", "gte", "lt", "lte"):
            if isinstance(actual, bool) or not isinstance(actual, (int, float)):
                return False, f"{cond.field}={actual!r} is not a number"
            ok = {
                "gt": actual > expected,
                "gte": actual >= expected,
                "lt": actual < expected,
                "lte": actual <= expected,
            }[cond.op]
        elif cond.op == "in":
            ok = actual in expected
        elif cond.op == "not_in":
            ok = actual not in expected
        elif cond.op == "contains":
            ok = expected in actual
        elif cond.op == "not_contains":
            ok = expected not in actual
        elif cond.op == "matches":
            ok = isinstance(actual, str) and re.search(expected, actual) is not None
        else:  # pragma: no cover - rejected at load time
            return False, f"unknown operator {cond.op!r}"
    except TypeError:
        return False, f"cannot compare {cond.field}={actual!r} with {expected!r}"
    return bool(ok), f"{cond.field}={_short(actual)}"


def _short(value: Any, limit: int = 60) -> str:
    s = repr(value)
    return s if len(s) <= limit else s[: limit - 3] + "..."


# --------------------------------------------------------------------------- parsing


def _str_list(value: Any, path: str, *, allow_empty: bool = False) -> tuple[str, ...]:
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, (list, tuple)) or not all(isinstance(v, str) for v in value):
        raise PolicyError("must be a string or a list of strings", path)
    if not value and not allow_empty:
        raise PolicyError("must not be empty", path)
    return tuple(value)


def _check_keys(data: Mapping[str, Any], allowed: set[str], path: str) -> None:
    unknown = sorted(set(data) - allowed)
    if unknown:
        where = f"{path}." if path else ""
        raise PolicyError(
            f"unknown key(s) {unknown}; allowed: {sorted(allowed)}", f"{where}{unknown[0]}"
        )


def _effect(value: Any, path: str) -> Effect:
    if isinstance(value, Effect):
        return value
    if isinstance(value, str):
        v = value.strip().lower().replace("-", "_")
        for e in Effect:
            if e.value == v:
                return e
    raise PolicyError(f"must be one of {[e.value for e in Effect]}, got {value!r}", path)


def _parse_condition(data: Any, path: str) -> Condition:
    if not isinstance(data, Mapping):
        raise PolicyError("must be a table/object with field, op and value", path)
    _check_keys(data, {"field", "op", "value"}, path)
    fld = data.get("field")
    if not isinstance(fld, str) or fld.split(".")[0] not in _FIELD_ROOTS:
        raise PolicyError(f"must start with one of {list(_FIELD_ROOTS)}", f"{path}.field")
    op = data.get("op")
    if op not in OPERATORS:
        raise PolicyError(f"must be one of {list(OPERATORS)}, got {op!r}", f"{path}.op")
    value = data.get("value")
    if op not in ("exists", "missing") and "value" not in data:
        raise PolicyError(f"operator {op!r} needs a value", path)
    if op in ("gt", "gte", "lt", "lte") and (
        isinstance(value, bool) or not isinstance(value, (int, float))
    ):
        raise PolicyError(f"operator {op!r} needs a number", f"{path}.value")
    if op in ("in", "not_in") and not isinstance(value, (list, tuple)):
        raise PolicyError(f"operator {op!r} needs a list", f"{path}.value")
    if isinstance(value, list):
        value = tuple(value)
    if op == "matches":
        if not isinstance(value, str):
            raise PolicyError("operator 'matches' needs a regex string", f"{path}.value")
        try:
            re.compile(value)
        except re.error as e:
            raise PolicyError(f"invalid regex: {e}", f"{path}.value") from e
    return Condition(field=fld, op=op, value=value)


def _parse_rate_limit(data: Any, path: str) -> RateLimit:
    if not isinstance(data, Mapping):
        raise PolicyError("must be a table/object with max and per_seconds", path)
    _check_keys(data, {"max", "per_seconds", "per"}, path)
    mx, per_s = data.get("max"), data.get("per_seconds")
    if isinstance(mx, bool) or not isinstance(mx, int) or mx < 1:
        raise PolicyError("must be an integer >= 1", f"{path}.max")
    if isinstance(per_s, bool) or not isinstance(per_s, (int, float)) or per_s <= 0:
        raise PolicyError("must be a number > 0", f"{path}.per_seconds")
    per = data.get("per", "agent")
    if per not in RATE_KEYS:
        raise PolicyError(f"must be one of {list(RATE_KEYS)}", f"{path}.per")
    return RateLimit(max=mx, per_seconds=float(per_s), per=per)


_RULE_KEYS = {
    "id",
    "effect",
    "agents",
    "actions",
    "resources",
    "when",
    "reason",
    "rate_limit",
    "description",
}


def _parse_rule(data: Any, idx: int, roles: Mapping[str, Any]) -> Rule:
    path = f"rules[{idx}]"
    if not isinstance(data, Mapping):
        raise PolicyError("must be a table/object", path)
    _check_keys(data, _RULE_KEYS, path)
    rid = data.get("id", f"rule-{idx}")
    if not isinstance(rid, str) or not rid:
        raise PolicyError("must be a non-empty string", f"{path}.id")
    if "effect" not in data:
        raise PolicyError("is required", f"{path}.effect")
    if "actions" not in data:
        raise PolicyError("is required (use '*' for any action)", f"{path}.actions")
    when_raw = data.get("when", [])
    if isinstance(when_raw, Mapping):
        when_raw = [when_raw]
    if not isinstance(when_raw, list):
        raise PolicyError("must be a list of conditions", f"{path}.when")
    reason = data.get("reason", "")
    if not isinstance(reason, str):
        raise PolicyError("must be a string", f"{path}.reason")
    rl = data.get("rate_limit")
    return Rule(
        id=rid,
        effect=_effect(data["effect"], f"{path}.effect"),
        actions=_str_list(data["actions"], f"{path}.actions"),
        agents=_str_list(data.get("agents", "*"), f"{path}.agents"),
        resources=_str_list(data.get("resources", "*"), f"{path}.resources"),
        when=tuple(_parse_condition(c, f"{path}.when[{i}]") for i, c in enumerate(when_raw)),
        reason=reason,
        rate_limit=_parse_rate_limit(rl, f"{path}.rate_limit") if rl is not None else None,
        description=str(data.get("description", "")),
    )


def _parse_policy(data: Any, *, name: str) -> Policy:
    if not isinstance(data, Mapping):
        raise PolicyError("policy must be a table/object at the top level")
    _check_keys(data, {"version", "name", "default", "roles", "rules", "approval_ttl_seconds"}, "")
    version = data.get("version", 1)
    if version != 1:
        raise PolicyError(f"unsupported policy version {version!r} (expected 1)", "version")
    roles_raw = data.get("roles", {})
    if not isinstance(roles_raw, Mapping):
        raise PolicyError("must be a table mapping role name to agent patterns", "roles")
    roles = {str(k): _str_list(v, f"roles.{k}", allow_empty=True) for k, v in roles_raw.items()}
    rules_raw = data.get("rules", [])
    if not isinstance(rules_raw, list):
        raise PolicyError("must be a list", "rules")
    rules = tuple(_parse_rule(r, i, roles) for i, r in enumerate(rules_raw))
    seen: set[str] = set()
    for i, r in enumerate(rules):
        if r.id in seen:
            raise PolicyError(f"duplicate rule id {r.id!r}", f"rules[{i}].id")
        seen.add(r.id)
    ttl = data.get("approval_ttl_seconds", 3600)
    if isinstance(ttl, bool) or not isinstance(ttl, (int, float)) or ttl <= 0:
        raise PolicyError("must be a number > 0", "approval_ttl_seconds")
    return Policy(
        rules=rules,
        roles=roles,
        default=_effect(data.get("default", "deny"), "default"),
        approval_ttl_seconds=float(ttl),
        name=str(data.get("name", name)),
    )


def load_policy(source: Policy | Mapping[str, Any] | str | os.PathLike[str]) -> Policy:
    """Load a policy from a :class:`Policy`, a dict, or a .toml/.json/.yaml file path."""
    if isinstance(source, Policy):
        return source
    if isinstance(source, Mapping):
        return Policy.from_dict(source)
    return Policy.from_file(source)
