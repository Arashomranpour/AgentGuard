from __future__ import annotations

import json

import pytest

from agentguard_policy import Effect, Policy, PolicyError, Request
from agentguard_policy.policy import Condition, check_condition, load_policy

from .conftest import SUPPORT_POLICY


def ev(policy: Policy, agent="bot", action="x", resource="", args=None, context=None):
    return policy.evaluate(Request(agent, action, resource, args or {}, context or {}))


# --------------------------------------------------------------------------- loading


def test_support_policy_loads_and_is_clean():
    p = Policy.from_file(SUPPORT_POLICY)
    assert p.name == "support-agent"
    assert len(p.rules) == 8
    assert p.default is Effect.DENY
    assert p.approval_ttl_seconds == 1800
    assert p.lint() == []


@pytest.mark.parametrize(
    "data, path",
    [
        ({"rules": [{"effect": "allow"}]}, "rules[0].actions"),
        ({"rules": [{"actions": "a"}]}, "rules[0].effect"),
        ({"rules": [{"effect": "permit", "actions": "a"}]}, "rules[0].effect"),
        ({"rules": [{"efect": "allow", "actions": "a"}]}, "rules[0].efect"),
        ({"rules": [{"effect": "allow", "actions": []}]}, "rules[0].actions"),
        ({"rules": [{"effect": "allow", "actions": [1]}]}, "rules[0].actions"),
        (
            {"rules": [{"effect": "allow", "actions": "a", "when": [{"field": "x", "op": "eq"}]}]},
            "rules[0].when[0].field",
        ),
        (
            {
                "rules": [
                    {
                        "effect": "allow",
                        "actions": "a",
                        "when": [{"field": "args.n", "op": "bigger", "value": 1}],
                    }
                ]
            },
            "rules[0].when[0].op",
        ),
        (
            {
                "rules": [
                    {
                        "effect": "allow",
                        "actions": "a",
                        "when": [{"field": "args.n", "op": "gt", "value": "5"}],
                    }
                ]
            },
            "rules[0].when[0].value",
        ),
        (
            {
                "rules": [
                    {
                        "effect": "allow",
                        "actions": "a",
                        "when": [{"field": "args.n", "op": "in", "value": "abc"}],
                    }
                ]
            },
            "rules[0].when[0].value",
        ),
        (
            {
                "rules": [
                    {
                        "effect": "allow",
                        "actions": "a",
                        "when": [{"field": "args.s", "op": "matches", "value": "("}],
                    }
                ]
            },
            "rules[0].when[0].value",
        ),
        (
            {
                "rules": [
                    {"effect": "allow", "actions": "a", "rate_limit": {"max": 0, "per_seconds": 1}}
                ]
            },
            "rules[0].rate_limit.max",
        ),
        (
            {
                "rules": [
                    {
                        "effect": "allow",
                        "actions": "a",
                        "rate_limit": {"max": 1, "per_seconds": 1, "per": "user"},
                    }
                ]
            },
            "rules[0].rate_limit.per",
        ),
        (
            {
                "rules": [
                    {"id": "a", "effect": "allow", "actions": "a"},
                    {"id": "a", "effect": "deny", "actions": "b"},
                ]
            },
            "rules[1].id",
        ),
        ({"version": 2, "rules": []}, "version"),
        ({"default": "maybe"}, "default"),
        ({"approval_ttl_seconds": 0}, "approval_ttl_seconds"),
        ({"roles": ["a"]}, "roles"),
        ({"rulez": []}, "rulez"),
    ],
)
def test_invalid_policies_point_at_the_bad_field(data, path):
    with pytest.raises(PolicyError) as e:
        Policy.from_dict(data)
    assert e.value.path == path


def test_top_level_must_be_mapping():
    with pytest.raises(PolicyError):
        Policy.from_dict([])  # type: ignore[arg-type]


def test_load_json_and_yaml_and_errors(tmp_path):
    data = {"rules": [{"effect": "allow", "actions": "a"}]}
    (tmp_path / "p.json").write_text(json.dumps(data))
    (tmp_path / "p.yaml").write_text("rules:\n  - effect: allow\n    actions: a\n")
    assert load_policy(tmp_path / "p.json").rules[0].actions == ("a",)
    assert load_policy(str(tmp_path / "p.yaml")).rules[0].effect is Effect.ALLOW
    (tmp_path / "bad.toml").write_text("rules = [")
    with pytest.raises(PolicyError, match="cannot parse"):
        load_policy(tmp_path / "bad.toml")
    (tmp_path / "p.ini").write_text("")
    with pytest.raises(PolicyError, match="unsupported"):
        load_policy(tmp_path / "p.ini")
    with pytest.raises(PolicyError, match="cannot read"):
        load_policy(tmp_path / "missing.toml")
    p = Policy.from_dict(data)
    assert load_policy(p) is p


def test_effect_spelling_is_forgiving():
    p = Policy.from_dict({"rules": [{"effect": "Require-Approval", "actions": "a"}]})
    assert p.rules[0].effect is Effect.REQUIRE_APPROVAL


# --------------------------------------------------------------------------- evaluation


def test_default_deny_and_default_allow():
    assert ev(Policy.from_dict({})).effect is Effect.DENY
    p = Policy.from_dict({"default": "allow"})
    assert ev(p).effect is Effect.ALLOW
    assert "default is allow" in p.lint()[0]


def test_precedence_deny_beats_approval_beats_allow():
    rules = [
        {"id": "allow", "effect": "allow", "actions": "*"},
        {"id": "approve", "effect": "require_approval", "actions": "pay.*"},
        {"id": "deny", "effect": "deny", "actions": "pay.crypto"},
    ]
    p = Policy.from_dict({"rules": rules})
    assert ev(p, action="read").rule.id == "allow"
    assert ev(p, action="pay.card").rule.id == "approve"
    e = ev(p, action="pay.crypto")
    assert e.effect is Effect.DENY and e.rule.id == "deny"
    assert [r.id for r in e.matched] == ["allow", "approve", "deny"]
    # order does not matter
    p2 = Policy.from_dict({"rules": list(reversed(rules))})
    assert ev(p2, action="pay.crypto").effect is Effect.DENY


def test_first_rule_wins_among_equal_effects():
    p = Policy.from_dict(
        {
            "rules": [
                {"id": "a", "effect": "deny", "actions": "*", "reason": "first"},
                {"id": "b", "effect": "deny", "actions": "*", "reason": "second"},
            ]
        }
    )
    assert ev(p).reason == "first"


def test_roles_and_agent_globs():
    p = Policy.from_dict(
        {
            "roles": {"analyst": ["research-*", "reporter"]},
            "rules": [
                {"id": "r", "effect": "allow", "agents": "role:analyst", "actions": "db.read"},
                {"id": "g", "effect": "allow", "agents": "ops-?", "actions": "db.write"},
            ],
        }
    )
    assert p.roles_for("research-7") == ("analyst",)
    assert ev(p, agent="research-7", action="db.read").effect is Effect.ALLOW
    assert ev(p, agent="reporter", action="db.read").effect is Effect.ALLOW
    assert ev(p, agent="intern", action="db.read").effect is Effect.DENY
    assert ev(p, agent="ops-1", action="db.write").effect is Effect.ALLOW
    assert ev(p, agent="ops-12", action="db.write").effect is Effect.DENY


def test_matching_is_case_sensitive():
    p = Policy.from_dict(
        {"rules": [{"effect": "deny", "actions": "db.drop"}, {"effect": "allow", "actions": "*"}]}
    )
    assert ev(p, action="DB.DROP").effect is Effect.ALLOW


def test_resources_default_matches_empty_resource():
    p = Policy.from_dict({"rules": [{"effect": "allow", "actions": "a"}]})
    assert ev(p, action="a").effect is Effect.ALLOW
    p2 = Policy.from_dict({"rules": [{"effect": "allow", "actions": "a", "resources": "t1"}]})
    assert ev(p2, action="a").effect is Effect.DENY
    assert ev(p2, action="a", resource="t1").effect is Effect.ALLOW


def test_traces_explain_every_rule():
    p = Policy.from_file(SUPPORT_POLICY)
    e = ev(p, agent="support-bot", action="payments.refund", args={"amount": 20})
    why = {t.rule.id: t.why for t in e.traces}
    assert why["small-refunds"] == "matched"
    assert (
        "condition `args.amount gt 50` is false (args.amount=20)"
        in why["large-refunds-need-a-human"]
    )
    assert why["read-customers"].startswith("action 'payments.refund' not in")
    assert ev(p, agent="mallory", action="kb.search").traces[0].why.startswith("agent 'mallory'")


# --------------------------------------------------------------------------- conditions


def R(**args):
    return Request("bot", "act", "res", args, {"env": "prod", "tags": ["a", "b"]})


@pytest.mark.parametrize(
    "cond, req, expected",
    [
        (Condition("args.n", "eq", 5), R(n=5), True),
        (Condition("args.n", "ne", 5), R(n=6), True),
        (Condition("args.n", "gt", 5), R(n=6), True),
        (Condition("args.n", "gte", 5), R(n=5), True),
        (Condition("args.n", "lt", 5), R(n=5), False),
        (Condition("args.n", "lte", 5.0), R(n=5), True),
        (Condition("args.n", "gt", 5), R(n="6"), False),  # strings are not numbers
        (Condition("args.n", "gt", 0), R(n=True), False),  # bools are not numbers
        (Condition("args.n", "gt", 5), R(), False),  # missing never satisfies comparisons
        (Condition("args.n", "ne", 5), R(), False),
        (Condition("args.c", "in", ("EUR", "USD")), R(c="EUR"), True),
        (Condition("args.c", "not_in", ("EUR", "USD")), R(c="GBP"), True),
        (Condition("args.c", "in", ("EUR",)), R(c=["unhashable"]), False),
        (Condition("args.to", "contains", "@x.com"), R(to="a@x.com"), True),
        (Condition("args.to", "not_contains", "@x.com"), R(to="a@y.com"), True),
        (Condition("args.n", "contains", "x"), R(n=5), False),  # type error -> false
        (Condition("args.q", "matches", r"(?i)drop\s+table"), R(q="DROP  TABLE x"), True),
        (Condition("args.q", "matches", "x"), R(q=5), False),
        (Condition("args.q", "exists"), R(q=None), True),
        (Condition("args.q", "missing"), R(), True),
        (Condition("args.user.id", "eq", 7), R(user={"id": 7}), True),
        (Condition("args.items.1", "eq", "b"), R(items=["a", "b"]), True),
        (Condition("args.items.-1", "eq", "b"), R(items=["a", "b"]), True),
        (Condition("args.items.5", "exists"), R(items=["a"]), False),
        (Condition("context.env", "eq", "prod"), R(), True),
        (Condition("context.tags", "contains", "b"), R(), True),
        (Condition("resource", "eq", "res"), R(), True),
        (Condition("agent", "eq", "bot"), R(), True),
        (Condition("agent.x", "exists"), R(), False),
        (Condition("args", "exists"), R(), True),
    ],
)
def test_conditions(cond, req, expected):
    assert check_condition(cond, req)[0] is expected


def test_lint_finds_problems():
    p = Policy.from_dict(
        {
            "roles": {"unused": ["x"]},
            "rules": [
                {"id": "all", "effect": "allow", "actions": "*"},
                {"id": "ghost", "effect": "allow", "agents": "role:nobody", "actions": "a"},
                {
                    "id": "rl",
                    "effect": "deny",
                    "actions": "b",
                    "rate_limit": {"max": 1, "per_seconds": 1},
                },
            ],
        }
    )
    w = "\n".join(p.lint())
    assert "allows every agent to do everything" in w
    assert "unknown role 'nobody'" in w
    assert "rate_limit only applies to allow rules" in w
    assert "role 'unused' is defined but no rule uses it" in w
