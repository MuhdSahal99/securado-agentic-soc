"""ApprovalRequest: a human gate on a proposed action.

Separation of duties: the requester can never approve their own request.
"""

from datetime import datetime
from enum import StrEnum
from typing import ClassVar, Self

from pydantic import Field, model_validator

from securado.common.ids import IdPrefix
from securado.contracts.base import (
    ActionId,
    Contract,
    Envelope,
    EvidenceId,
    RunId,
    UtcDatetime,
)
from securado.contracts.tool_call import RiskClass


class ApprovalStatus(StrEnum):
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"
    EXPIRED = "expired"


class Vote(StrEnum):
    APPROVE = "approve"
    REJECT = "reject"


class ApproverDecision(Contract):
    approver_id: str = Field(min_length=1, max_length=200)
    vote: Vote
    decided_at: UtcDatetime
    comment: str = Field(default="", max_length=2000)


class ApprovalRequest(Envelope):
    ID_PREFIX: ClassVar[IdPrefix] = IdPrefix.APPROVAL

    run_id: RunId
    action_id: ActionId
    requested_by: str = Field(min_length=1, max_length=200)
    action_summary: str = Field(min_length=1, max_length=2000)
    rationale: str = Field(min_length=1, max_length=4000)
    evidence: tuple[EvidenceId, ...] = ()
    risk_class: RiskClass
    approver_group: str = Field(min_length=1, max_length=200)
    required_approvals: int = Field(default=1, ge=1, le=3)
    expires_at: UtcDatetime
    decisions: tuple[ApproverDecision, ...] = ()

    @model_validator(mode="after")
    def _check(self) -> Self:
        if self.expires_at <= self.created_at:
            raise ValueError("expires_at must be after created_at")
        approvers = [d.approver_id for d in self.decisions]
        if len(set(approvers)) != len(approvers):
            raise ValueError("each approver may decide only once")
        if self.requested_by in approvers:
            raise ValueError("the requester cannot approve their own request")
        if any(d.decided_at > self.expires_at for d in self.decisions):
            raise ValueError("decision recorded after expiry")
        return self

    def status(self, now: datetime) -> ApprovalStatus:
        if any(d.vote is Vote.REJECT for d in self.decisions):
            return ApprovalStatus.REJECTED
        if sum(d.vote is Vote.APPROVE for d in self.decisions) >= self.required_approvals:
            return ApprovalStatus.APPROVED
        if now >= self.expires_at:
            return ApprovalStatus.EXPIRED
        return ApprovalStatus.PENDING

    def with_decision(self, decision: ApproverDecision) -> Self:
        if self.status(decision.decided_at) is not ApprovalStatus.PENDING:
            raise ValueError("approval is no longer pending")
        return self.evolve(decisions=(*self.decisions, decision))
