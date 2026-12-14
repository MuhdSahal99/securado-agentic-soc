import itertools
from datetime import UTC, datetime
from pathlib import Path

import pytest
from pydantic import ValidationError

from securado.common.errors import ConfigurationError
from securado.contracts.task import Role
from securado.contracts.tool_call import RiskClass
from securado.harness.policy import (
    DEFAULT_DENY_RULE,
    AssetCriticality,
    Decision,
    HourWindow,
    Match,
    PolicyEngine,
    PolicyInput,
    PolicySet,
    Rule,
    load_policy,
)

DEFAULT_POLICY = Path(__file__).parents[2] / "configs" / "policies" / "default.yaml"
NOON = datetime(2026, 6, 1, 12, tzinfo=UTC)
TOOLS = (
    "evidence.query",
    "case.add_note",
    "case.propose_finding",
    "ticket.create",
    "response.isolate_host",
    "response.disable_account",
    "notify.send",
    "rp360.incident.note",
    "rp360.incident.claim",
    "rp360.incident.triage_complete",
    "rp360.incident.verdict",
    "rp360.observable.verdict",
    "rp360.report.draft",
    "rp360.response.request",
    "rp360.escalation.open",
)
RP360_LOW_WRITE = {
    Role.TRIAGE: {"rp360.incident.claim", "rp360.incident.start", "rp360.incident.severity"},
    Role.INVESTIGATION: {
        "rp360.observable.verdict",
        "rp360.incident.hold",
        "rp360.incident.release_hold",
        "rp360.incident.severity",
    },
    Role.VERDICT: {"rp360.incident.triage_complete", "rp360.incident.release_hold"},
    Role.COMMUNICATION: {"rp360.report.draft", "rp360.report.submit"},
}
HIGH = {RiskClass.HIGH_WRITE, RiskClass.DESTRUCTIVE}


def make_input(**overrides):
    fields = {
        "tenant_id": "acme",
        "role": Role.INVESTIGATION,
        "tool_name": "evidence.query",
        "risk_class": RiskClass.READ,
        "asset_criticality": AssetCriticality.LOW,
        "confidence": None,
        "at": NOON,
    }
    return PolicyInput(**(fields | overrides))


def oracle(role, tool, risk, crit, conf):  # noqa: PLR0911
    """The default policy written out by hand from spec section 9."""
    triage_blocked = ("response.", "rp360.response.", "rp360.escalation.")
    if role is Role.TRIAGE and tool.startswith(triage_blocked):
        return (Decision.DENY, None, 0)
    if role is Role.COMMUNICATION and risk in HIGH:
        return (Decision.DENY, None, 0)
    if risk is RiskClass.DESTRUCTIVE:
        two = crit in {AssetCriticality.CRITICAL, AssetCriticality.UNKNOWN}
        return (Decision.REQUIRE_APPROVAL, "soc-l3", 2 if two else 1)
    if risk is RiskClass.HIGH_WRITE:
        return (Decision.REQUIRE_APPROVAL, "soc-l2", 1)
    if risk is RiskClass.READ or tool in {"case.add_note", "rp360.incident.note"}:
        return (Decision.ALLOW, None, 0)
    if tool in RP360_LOW_WRITE.get(role, set()):
        return (Decision.ALLOW, None, 0)
    finder = role in {Role.INVESTIGATION, Role.VERDICT_VALIDATION}
    if tool == "case.propose_finding" and finder and conf is not None and conf >= 0.5:
        return (Decision.ALLOW, None, 0)
    return (Decision.DENY, None, 0)


def test_default_policy_exhaustive():
    engine = PolicyEngine(load_policy(DEFAULT_POLICY))
    combos = itertools.product(Role, TOOLS, RiskClass, AssetCriticality, (None, 0.3, 0.5, 0.9))
    checked = 0
    for role, tool, risk, crit, conf in combos:
        got = engine.evaluate(
            make_input(
                role=role, tool_name=tool, risk_class=risk, asset_criticality=crit, confidence=conf
            )
        )
        assert (got.decision, got.approver_group, got.required_approvals) == oracle(
            role, tool, risk, crit, conf
        ), (role, tool, risk, crit, conf, got)
        assert got.policy_version == "2026-12-14.1"
        checked += 1
    assert checked == len(Role) * len(TOOLS) * 4 * 5 * 4


def test_decision_names_matched_rule():
    engine = PolicyEngine(load_policy(DEFAULT_POLICY))
    got = engine.evaluate(make_input(tool_name="case.add_note", risk_class=RiskClass.LOW_WRITE))
    assert got.rule_id == "case-note.auto-allow"
    assert got.matched_rules == ("case-note.auto-allow",)
    denied = engine.evaluate(make_input(tool_name="ticket.create", risk_class=RiskClass.LOW_WRITE))
    assert denied.rule_id == DEFAULT_DENY_RULE


def test_empty_policy_denies_everything():
    got = PolicyEngine(PolicySet(version="v")).evaluate(make_input())
    assert got.decision is Decision.DENY
    assert got.rule_id == DEFAULT_DENY_RULE


@pytest.mark.parametrize(
    ("window", "hour", "inside"),
    [
        ((9, 17), 9, True),
        ((9, 17), 17, False),
        ((22, 6), 23, True),
        ((22, 6), 5, True),
        ((22, 6), 12, False),
        ((0, 24), 23, True),
    ],
)
def test_hour_window(window, hour, inside):
    assert HourWindow(start=window[0], end=window[1]).contains(hour) is inside


def test_tenant_confidence_and_hour_conditions():
    rule = Rule(
        id="night.read",
        effect=Decision.ALLOW,
        match=Match(
            tenants=frozenset({"acme"}),
            risk_classes=frozenset({RiskClass.READ}),
            min_confidence=0.8,
            hours_utc=HourWindow(start=22, end=6),
        ),
    )
    engine = PolicyEngine(PolicySet(version="v", rules=(rule,)))
    night = NOON.replace(hour=23)
    assert engine.evaluate(make_input(confidence=0.9, at=night)).decision is Decision.ALLOW
    for miss in ({"confidence": None}, {"confidence": 0.7}, {"tenant_id": "globex"}, {"at": NOON}):
        params = {"confidence": 0.9, "at": night} | miss
        assert engine.evaluate(make_input(**params)).decision is Decision.DENY, miss


@pytest.mark.parametrize(
    "rule",
    [
        {"id": "a", "effect": "allow"},
        {"id": "a", "effect": "allow", "match": {"risk_classes": ["read", "destructive"]}},
        {"id": "a", "effect": "require_approval"},
        {"id": "a", "effect": "deny", "approval": {"group": "g"}},
        {"id": "Bad Id", "effect": "deny"},
    ],
)
def test_invalid_rules_rejected(rule):
    with pytest.raises(ValidationError):
        PolicySet.model_validate({"version": "v", "rules": [rule]})


def test_duplicate_rule_ids_rejected():
    rule = {"id": "a", "effect": "deny"}
    with pytest.raises(ValidationError):
        PolicySet.model_validate({"version": "v", "rules": [rule, rule]})


def test_load_policy_errors(tmp_path):
    bad_yaml = tmp_path / "bad.yaml"
    bad_yaml.write_text("rules: [")
    allow_all = tmp_path / "allow.yaml"
    allow_all.write_text("version: v\nrules:\n  - {id: all, effect: allow}\n")
    for path in (bad_yaml, allow_all, tmp_path / "missing.yaml"):
        with pytest.raises(ConfigurationError):
            load_policy(path)
