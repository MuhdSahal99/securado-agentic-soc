"""Policy engine: the only component that can ALLOW a proposed action.

Default deny. Rules come from versioned YAML (configs/policies/*.yaml) and
match on tenant, role, tool, risk class, asset criticality, UTC hour and
model confidence. All matching rules are combined, most restrictive first:

    DENY  >  REQUIRE_APPROVAL (most approvals wins)  >  ALLOW  >  default DENY

so the result never depends on rule order. Two floors are enforced in code
and cannot be configured away: high_write and destructive actions are never
auto-allowed, and destructive actions on critical (or unknown) assets need
two approvers. Every decision names the rule that produced it.
"""

from collections.abc import Iterable
from enum import StrEnum
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Self

import yaml
from pydantic import Field, model_validator

from securado.common.errors import ConfigurationError
from securado.common.tenancy import TENANT_ID_PATTERN
from securado.contracts.base import Contract, UtcDatetime
from securado.contracts.task import Role
from securado.contracts.tool_call import TOOL_NAME_PATTERN, RiskClass

DEFAULT_DENY_RULE = "default.deny"
FLOOR_NO_AUTO_ALLOW = "floor.high_risk_requires_approval"
HIGH_RISK = frozenset({RiskClass.HIGH_WRITE, RiskClass.DESTRUCTIVE})
TWO_PERSON = 2


class Decision(StrEnum):
    ALLOW = "allow"
    REQUIRE_APPROVAL = "require_approval"
    DENY = "deny"


class AssetCriticality(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"
    UNKNOWN = "unknown"


TWO_PERSON_ASSETS = frozenset({AssetCriticality.CRITICAL, AssetCriticality.UNKNOWN})


class PolicyInput(Contract):
    """Facts the harness supplies. Nothing here comes from the model's say-so."""

    tenant_id: str = Field(pattern=TENANT_ID_PATTERN)
    role: Role
    tool_name: str = Field(pattern=TOOL_NAME_PATTERN, max_length=100)
    risk_class: RiskClass
    asset_criticality: AssetCriticality = AssetCriticality.UNKNOWN
    confidence: float | None = Field(default=None, ge=0.0, le=1.0)
    at: UtcDatetime


class HourWindow(Contract):
    """UTC hours [start, end). Wraps midnight when start > end."""

    start: int = Field(ge=0, le=23)
    end: int = Field(ge=0, le=24)

    def contains(self, hour: int) -> bool:
        if self.start <= self.end:
            return self.start <= hour < self.end
        return hour >= self.start or hour < self.end


class Match(Contract):
    """A rule condition. An omitted field matches anything."""

    tenants: frozenset[str] | None = None
    roles: frozenset[Role] | None = None
    tools: tuple[str, ...] | None = None
    risk_classes: frozenset[RiskClass] | None = None
    asset_criticality: frozenset[AssetCriticality] | None = None
    min_confidence: float | None = Field(default=None, ge=0.0, le=1.0)
    hours_utc: HourWindow | None = None

    def matches(self, given: PolicyInput) -> bool:
        checks = (
            self.tenants is None or given.tenant_id in self.tenants,
            self.roles is None or given.role in self.roles,
            self.tools is None or any(fnmatchcase(given.tool_name, p) for p in self.tools),
            self.risk_classes is None or given.risk_class in self.risk_classes,
            self.asset_criticality is None or given.asset_criticality in self.asset_criticality,
            self.min_confidence is None
            or (given.confidence is not None and given.confidence >= self.min_confidence),
            self.hours_utc is None or self.hours_utc.contains(given.at.hour),
        )
        return all(checks)


class Approval(Contract):
    group: str = Field(min_length=1, max_length=200)
    required: int = Field(default=1, ge=1, le=3)


class Rule(Contract):
    id: str = Field(pattern=r"^[a-z0-9][a-z0-9_.-]*$", max_length=100)
    description: str = ""
    effect: Decision
    match: Match = Field(default_factory=Match)
    approval: Approval | None = None

    @model_validator(mode="after")
    def _check(self) -> Self:
        if (self.effect is Decision.REQUIRE_APPROVAL) != (self.approval is not None):
            raise ValueError(f"rule {self.id}: approval is required for, and only for, approvals")
        risks = self.match.risk_classes
        if self.effect is Decision.ALLOW and (risks is None or risks & HIGH_RISK):
            raise ValueError(f"rule {self.id}: allow rules must be limited to read/low_write")
        return self


class PolicySet(Contract):
    version: str = Field(min_length=1, max_length=100)
    rules: tuple[Rule, ...] = ()

    @model_validator(mode="after")
    def _unique_ids(self) -> Self:
        ids = [r.id for r in self.rules]
        if len(set(ids)) != len(ids):
            raise ValueError("rule ids must be unique")
        return self


class PolicyDecision(Contract):
    decision: Decision
    rule_id: str
    reason: str
    policy_version: str
    approver_group: str | None = None
    required_approvals: int = 0
    matched_rules: tuple[str, ...] = ()


def _strictest_approval(rules: Iterable[Rule]) -> tuple[Rule, Approval]:
    """Most approvals wins; ties break on rule id so rule order never matters."""
    pairs = [(r, r.approval) for r in rules if r.approval is not None]
    return min(pairs, key=lambda pair: (-pair[1].required, pair[0].id))


def _combine(policy: PolicySet, matched: list[Rule]) -> PolicyDecision:
    names = tuple(sorted(r.id for r in matched))
    base = {"policy_version": policy.version, "matched_rules": names}
    by_effect = {e: [r for r in matched if r.effect is e] for e in Decision}
    if by_effect[Decision.DENY]:
        rule = min(by_effect[Decision.DENY], key=lambda r: r.id)
        return PolicyDecision(decision=Decision.DENY, rule_id=rule.id, reason="denied", **base)
    if by_effect[Decision.REQUIRE_APPROVAL]:
        rule, approval = _strictest_approval(by_effect[Decision.REQUIRE_APPROVAL])
        return PolicyDecision(
            decision=Decision.REQUIRE_APPROVAL,
            rule_id=rule.id,
            reason="approval required",
            approver_group=approval.group,
            required_approvals=approval.required,
            **base,
        )
    if by_effect[Decision.ALLOW]:
        rule = min(by_effect[Decision.ALLOW], key=lambda r: r.id)
        return PolicyDecision(decision=Decision.ALLOW, rule_id=rule.id, reason="allowed", **base)
    return PolicyDecision(
        decision=Decision.DENY, rule_id=DEFAULT_DENY_RULE, reason="no rule matched", **base
    )


def _apply_floors(given: PolicyInput, result: PolicyDecision) -> PolicyDecision:
    if result.decision is Decision.ALLOW and given.risk_class in HIGH_RISK:
        return result.model_copy(
            update={
                "decision": Decision.DENY,
                "rule_id": FLOOR_NO_AUTO_ALLOW,
                "reason": f"{given.risk_class} is never auto-allowed",
            }
        )
    needs_two = (
        given.risk_class is RiskClass.DESTRUCTIVE and given.asset_criticality in TWO_PERSON_ASSETS
    )
    if (
        result.decision is Decision.REQUIRE_APPROVAL
        and needs_two
        and result.required_approvals < TWO_PERSON
    ):
        return result.model_copy(
            update={
                "required_approvals": TWO_PERSON,
                "reason": "destructive on critical or unknown asset needs two approvers",
            }
        )
    return result


class PolicyEngine:
    def __init__(self, policy: PolicySet) -> None:
        self._policy = policy

    @property
    def version(self) -> str:
        return self._policy.version

    def evaluate(self, given: PolicyInput) -> PolicyDecision:
        matched = [r for r in self._policy.rules if r.match.matches(given)]
        return _apply_floors(given, _combine(self._policy, matched))


def load_policy(path: Path) -> PolicySet:
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
        return PolicySet.model_validate(raw)
    except (OSError, yaml.YAMLError, ValueError) as exc:
        raise ConfigurationError(f"invalid policy file {path.name}: {exc}") from exc
