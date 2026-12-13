from hypothesis import given, settings
from hypothesis import strategies as st
from policy_strategies import TENANTS, inputs, name_rules, rule_bodies, rule_lists

from securado.contracts.tool_call import RiskClass
from securado.harness.policy import (
    FLOOR_NO_AUTO_ALLOW,
    AssetCriticality,
    Decision,
    Match,
    PolicyEngine,
    PolicySet,
    Rule,
)

STRICTNESS = {Decision.ALLOW: 0, Decision.REQUIRE_APPROVAL: 1, Decision.DENY: 2}


def evaluate(rules, given_input):
    return PolicyEngine(PolicySet(version="v", rules=tuple(rules))).evaluate(given_input)


@given(rules=rule_lists, given_input=inputs, data=st.data())
def test_rule_order_never_matters(rules, given_input, data):
    shuffled = data.draw(st.permutations(rules))
    assert evaluate(rules, given_input) == evaluate(shuffled, given_input)


@given(rules=rule_lists, given_input=inputs)
def test_high_risk_is_never_auto_allowed(rules, given_input):
    got = evaluate(rules, given_input)
    if given_input.risk_class in {RiskClass.HIGH_WRITE, RiskClass.DESTRUCTIVE}:
        assert got.decision is not Decision.ALLOW


@given(rules=rule_lists, given_input=inputs)
def test_destructive_on_critical_or_unknown_needs_two(rules, given_input):
    got = evaluate(rules, given_input)
    critical = given_input.asset_criticality in {
        AssetCriticality.CRITICAL,
        AssetCriticality.UNKNOWN,
    }
    if given_input.risk_class is RiskClass.DESTRUCTIVE and critical:
        assert got.decision is Decision.DENY or got.required_approvals >= 2


@given(rules=rule_lists, given_input=inputs)
def test_allow_needs_a_matching_allow_rule(rules, given_input):
    got = evaluate(rules, given_input)
    if got.decision is Decision.ALLOW:
        assert got.rule_id in got.matched_rules
        rule = next(r for r in rules if r.id == got.rule_id)
        assert rule.effect is Decision.ALLOW
        assert not any(r.effect is not Decision.ALLOW for r in rules if r.id in got.matched_rules)


@given(rules=rule_lists, extra=rule_bodies(), given_input=inputs)
def test_adding_a_deny_never_loosens(rules, extra, given_input):
    deny = Rule(id="extra", effect=Decision.DENY, match=extra["match"])
    before = evaluate(rules, given_input)
    after = evaluate((*rules, deny), given_input)
    assert STRICTNESS[after.decision] >= STRICTNESS[before.decision]


@given(rules=rule_lists, extra=st.lists(rule_bodies(), max_size=3), given_input=inputs)
def test_rules_for_another_tenant_change_nothing(rules, extra, given_input):
    other = next(t for t in TENANTS if t != given_input.tenant_id)
    scoped = [
        Rule(
            id=r.id,
            effect=r.effect,
            approval=r.approval,
            match=r.match.model_copy(update={"tenants": frozenset({other})}),
        )
        for r in name_rules(extra, prefix="x")
    ]
    assert evaluate(rules, given_input) == evaluate((*rules, *scoped), given_input)


@settings(max_examples=50)
@given(given_input=inputs)
def test_floor_holds_even_for_unvalidated_rules(given_input):
    allow_all = Rule.model_construct(
        id="allow-all", description="", effect=Decision.ALLOW, match=Match(), approval=None
    )
    policy = PolicySet.model_construct(version="v", rules=(allow_all,))
    got = PolicyEngine(policy).evaluate(given_input)
    if given_input.risk_class in {RiskClass.HIGH_WRITE, RiskClass.DESTRUCTIVE}:
        assert got.decision is Decision.DENY
        assert got.rule_id == FLOOR_NO_AUTO_ALLOW
    else:
        assert got.decision is Decision.ALLOW
