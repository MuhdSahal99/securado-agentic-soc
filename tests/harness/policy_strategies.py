"""Hypothesis strategies for policy property tests."""

from datetime import UTC, datetime

from hypothesis import strategies as st

from securado.contracts.task import Role
from securado.contracts.tool_call import RiskClass
from securado.harness.policy import (
    Approval,
    AssetCriticality,
    Decision,
    HourWindow,
    Match,
    PolicyInput,
    Rule,
)

TENANTS = ("acme", "globex", "initech")
TOOLS = ("evidence.query", "case.add_note", "case.propose_finding", "response.isolate_host")
PATTERNS = (*TOOLS, "response.*", "case.*", "*")
LOW_RISK = (RiskClass.READ, RiskClass.LOW_WRITE)

inputs = st.builds(
    PolicyInput,
    tenant_id=st.sampled_from(TENANTS),
    role=st.sampled_from(Role),
    tool_name=st.sampled_from(TOOLS),
    risk_class=st.sampled_from(RiskClass),
    asset_criticality=st.sampled_from(AssetCriticality),
    confidence=st.none() | st.floats(0, 1),
    at=st.datetimes(min_value=datetime(2026, 1, 1), max_value=datetime(2027, 1, 1)).map(
        lambda d: d.replace(tzinfo=UTC)
    ),
)


def _maybe(strategy):
    return st.none() | strategy


def _match(risks):
    return st.builds(
        Match,
        tenants=_maybe(st.frozensets(st.sampled_from(TENANTS), min_size=1)),
        roles=_maybe(st.frozensets(st.sampled_from(Role), min_size=1)),
        tools=_maybe(st.lists(st.sampled_from(PATTERNS), min_size=1, max_size=3).map(tuple)),
        risk_classes=risks,
        asset_criticality=_maybe(st.frozensets(st.sampled_from(AssetCriticality), min_size=1)),
        min_confidence=_maybe(st.floats(0, 1)),
        hours_utc=_maybe(st.builds(HourWindow, start=st.integers(0, 23), end=st.integers(0, 24))),
    )


@st.composite
def rule_bodies(draw):
    effect = draw(st.sampled_from(Decision))
    if effect is Decision.ALLOW:
        risks = st.frozensets(st.sampled_from(LOW_RISK), min_size=1)
    else:
        risks = _maybe(st.frozensets(st.sampled_from(RiskClass), min_size=1))
    approval = None
    if effect is Decision.REQUIRE_APPROVAL:
        approval = draw(
            st.builds(Approval, group=st.sampled_from(("g1", "g2")), required=st.integers(1, 3))
        )
    return {"effect": effect, "match": draw(_match(risks)), "approval": approval}


def name_rules(bodies, prefix="r"):
    return tuple(Rule(id=f"{prefix}{i}", **body) for i, body in enumerate(bodies))


rule_lists = st.lists(rule_bodies(), max_size=8).map(name_rules)
