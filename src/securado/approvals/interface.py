"""ApprovalStore and ActionStore protocols, plus the pure rules both
implementations share (ADR-0012).

Approvals: creation is idempotent per action; decisions are applied
atomically (two approvers can't race past the contract's checks); a
resolved approval (approved, rejected or expired) is handed to the resumer
until it is marked handled. Actions: one record per idempotency key whose
stages (requested, approved, executed, verified) only ever get added.
"""

from datetime import datetime
from typing import Protocol

from securado.common.errors import ValidationFailedError
from securado.common.tenancy import TenantContext
from securado.contracts.action import ActionRecord
from securado.contracts.approval import ApprovalRequest, ApprovalStatus, ApproverDecision

_STAGES = ("requested", "approved", "executed", "verified")
_FROZEN = ("run_id", "tool_name", "args_hash", "risk_class", "idempotency_key", "tenant_id")


class ApprovalStore(Protocol):
    def create(self, ctx: TenantContext, request: ApprovalRequest) -> ApprovalRequest:
        """Store ``request``, or return the one already stored for its action."""
        ...

    def get(self, ctx: TenantContext, approval_id: str) -> ApprovalRequest: ...

    def decide(
        self, ctx: TenantContext, approval_id: str, decision: ApproverDecision
    ) -> ApprovalRequest:
        """Append one decision atomically. Not pending -> ValidationFailedError."""
        ...

    def list_open(self, ctx: TenantContext, now: datetime) -> list[ApprovalRequest]:
        """Pending, unexpired requests of the tenant, oldest first."""
        ...

    def for_run(self, ctx: TenantContext, run_id: str) -> list[ApprovalRequest]: ...

    def due(self, now: datetime, limit: int = 100) -> list[ApprovalRequest]:
        """Resolved (approved, rejected or expired) but not yet handled. All tenants."""
        ...

    def mark_handled(self, ctx: TenantContext, approval_id: str, at: datetime) -> None: ...


class ActionStore(Protocol):
    def record(self, ctx: TenantContext, action: ActionRecord) -> ActionRecord:
        """Store ``action``, or return the one already stored for its idempotency key."""
        ...

    def get(self, ctx: TenantContext, action_id: str) -> ActionRecord: ...

    def update(self, ctx: TenantContext, action: ActionRecord) -> ActionRecord:
        """Replace with a later version; stages may only be added."""
        ...

    def for_run(self, ctx: TenantContext, run_id: str) -> list[ActionRecord]: ...


def apply_decision(request: ApprovalRequest, decision: ApproverDecision) -> ApprovalRequest:
    """The contract's rules, surfaced as a ValidationFailedError."""
    try:
        return request.with_decision(decision)
    except ValueError as exc:
        raise ValidationFailedError(str(exc), details={"approval_id": request.id}) from exc


def is_resolved(request: ApprovalRequest, now: datetime) -> bool:
    return request.status(now) is not ApprovalStatus.PENDING


def check_progression(before: ActionRecord, after: ActionRecord) -> None:
    """Identity never changes and a filled stage never changes or disappears."""
    if before.id != after.id:
        raise ValidationFailedError("action id mismatch")
    for name in _FROZEN:
        if getattr(before, name) != getattr(after, name):
            raise ValidationFailedError(f"action {name} cannot change", details={"id": before.id})
    for stage in _STAGES:
        old = getattr(before, stage)
        if old is not None and getattr(after, stage) != old:
            raise ValidationFailedError(f"action stage {stage} is final", details={"id": before.id})
