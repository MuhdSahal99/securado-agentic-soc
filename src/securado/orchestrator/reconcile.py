"""Reconciliation: combine role results into one proposed case verdict.

The verdict is a PROPOSAL for RiskPulse and the analyst, never case truth
(rule 2). It is only "agreed" when Verdict Validation independently agrees
with the investigation, or a human approved it after a disagreement.
Otherwise the case escalates to a human. Role outputs are untrusted model
output that already passed schema and citation checks (ADR-0018).
"""

from collections.abc import Mapping
from decimal import Decimal
from enum import StrEnum

from pydantic import Field, JsonValue

from securado.contracts.base import Contract
from securado.contracts.task import Role
from securado.orchestrator.workflow import NodeKind, Workflow

INCONCLUSIVE = "inconclusive"


class Agreement(StrEnum):
    VALIDATED = "validated"
    HUMAN_CONFIRMED = "human_confirmed"
    DISPUTED = "disputed"
    MISSING = "missing"


class Limits(Contract):
    delegations: int = Field(default=0, ge=0)
    cost_usd: Decimal = Field(default=Decimal(0), ge=0)


def over_limits(workflow: Workflow, spent: Limits) -> str | None:
    """Why the orchestrator must stop delegating, or None."""
    if spent.delegations >= workflow.max_delegations:
        return f"delegation limit reached ({workflow.max_delegations})"
    if spent.cost_usd >= workflow.max_cost_usd:
        return f"cost limit reached (${workflow.max_cost_usd})"
    return None


class CaseVerdict(Contract):
    verdict: str = INCONCLUSIVE
    agreement: Agreement = Agreement.MISSING
    escalate: bool = True
    summary: str = ""
    findings: tuple[dict[str, JsonValue], ...] = ()
    approval_ids: tuple[str, ...] = ()
    issues: tuple[dict[str, JsonValue], ...] = ()


def _outputs(
    workflow: Workflow, state: Mapping[str, JsonValue], role: Role
) -> list[dict[str, JsonValue]]:
    found = []
    for node in workflow.nodes:
        value = state.get(node.id)
        if node.kind is NodeKind.AGENT and node.role is role and isinstance(value, dict):
            found.append(value)
    return found


def _list(value: JsonValue) -> list[JsonValue]:
    return value if isinstance(value, list) else []


def _items(outputs: list[dict[str, JsonValue]], key: str) -> list[JsonValue]:
    return [item for out in outputs for item in _list(out.get(key))]


def _approved(workflow: Workflow, state: Mapping[str, JsonValue]) -> bool:
    return any(
        node.kind is NodeKind.APPROVAL
        and isinstance(decision := state.get(node.id), dict)
        and decision.get("status") == "approved"
        for node in workflow.nodes
    )


def reconcile(workflow: Workflow, state: Mapping[str, JsonValue]) -> CaseVerdict:
    investigations = _outputs(workflow, state, Role.INVESTIGATION)
    with_verdict = [o for o in investigations if isinstance(o.get("verdict"), str)]
    if not with_verdict:
        return CaseVerdict(summary="no investigation result")
    primary = with_verdict[0]
    verdict = str(primary["verdict"])
    findings: dict[str, dict[str, JsonValue]] = {}
    for item in _items(investigations, "findings"):
        if isinstance(item, dict):
            findings.setdefault(str(item.get("statement")), item)
    approvals = sorted({str(a) for a in _items(investigations, "approval_ids")})
    validations = _outputs(workflow, state, Role.VERDICT_VALIDATION)
    latest = validations[-1] if validations else None
    issues = [i for i in _list(latest.get("issues")) if isinstance(i, dict)] if latest else []
    if latest is not None and latest.get("agrees") is True and latest.get("verdict") == verdict:
        agreement = Agreement.VALIDATED
    elif _approved(workflow, state):
        agreement = Agreement.HUMAN_CONFIRMED
    else:
        agreement = Agreement.DISPUTED if latest is not None else Agreement.MISSING
    agreed = agreement in {Agreement.VALIDATED, Agreement.HUMAN_CONFIRMED}
    return CaseVerdict(
        verdict=verdict if agreed else INCONCLUSIVE,
        agreement=agreement,
        escalate=not agreed,
        summary=str(primary.get("summary", "")),
        findings=tuple(findings.values()),
        approval_ids=tuple(approvals),
        issues=tuple(issues),
    )
