"""Property tests: invariants that must hold for any policy and any request."""

from __future__ import annotations

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from agentguard_policy import Effect, Guard, Policy, Request

names = st.sampled_from(["a", "b", "c"])
patterns = st.sampled_from(["*", "a", "b", "a*", "c?"])
effects = st.sampled_from(["allow", "deny", "require_approval"])
rule = st.fixed_dictionaries(
    {
        "effect": effects,
        "agents": st.lists(patterns, min_size=1, max_size=2),
        "actions": st.lists(patterns, min_size=1, max_size=2),
        "resources": st.lists(patterns, min_size=1, max_size=2),
    },
    optional={"when": st.just([{"field": "args.n", "op": "gt", "value": 5}])},
)
policies = st.fixed_dictionaries({"rules": st.lists(rule, max_size=6), "default": effects}).map(
    lambda d: {**d, "rules": [{**r, "id": f"r{i}"} for i, r in enumerate(d["rules"])]}
)
requests = st.tuples(names, names, names, st.integers(0, 10))


@settings(max_examples=300, suppress_health_check=[HealthCheck.too_slow])
@given(policies, requests)
def test_strictest_matching_rule_always_wins(data, req):
    agent, action, resource, n = req
    policy = Policy.from_dict(data)
    g = Guard(policy, db=":memory:", audit=False)
    d = g.check(agent, action, resource, {"n": n}, dry_run=True)
    ev = policy.evaluate(Request(agent, action, resource, {"n": n}))
    matched = {r.effect for r in ev.matched}
    if Effect.DENY in matched:
        assert d.effect is Effect.DENY
    elif Effect.REQUIRE_APPROVAL in matched:
        assert d.effect is Effect.REQUIRE_APPROVAL
    elif Effect.ALLOW in matched:
        assert d.effect is Effect.ALLOW
    else:
        assert d.effect is policy.default and d.rule_id is None
    g.close()


@settings(max_examples=100, suppress_health_check=[HealthCheck.too_slow])
@given(policies, st.lists(requests, max_size=8))
def test_dry_run_never_writes(data, reqs):
    g = Guard(data, db=":memory:")
    for agent, action, resource, n in reqs:
        g.check(agent, action, resource, {"n": n}, dry_run=True)
    assert g.store.audit() == [] and g.store.list_approvals("all") == []
    g.close()
