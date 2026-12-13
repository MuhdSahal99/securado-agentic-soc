"""Approval routes of the Agentic Gateway (ADR-0015).

GET  /v1/approvals                    open requests of the caller's tenant
GET  /v1/approvals/{approval_id}      one request with its votes
POST /v1/approvals/{approval_id}/decision   approve or reject

Reading needs ``approvals:read``; deciding needs a human caller with
``approvals:decide`` and ``approver:<group>``. ``action_summary`` and
``rationale`` were written from the agent's proposal: show them as data.
"""

from typing import Annotated

from fastapi import APIRouter, Header
from pydantic import Field

from securado.common.tenancy import TenantContext
from securado.contracts.approval import ApprovalRequest, ApprovalStatus, Vote
from securado.contracts.base import Contract, UtcDatetime
from securado.contracts.tool_call import RiskClass
from securado.gateways.agentic.auth import Authenticator
from securado.harness.approvals import ApprovalService


class DecisionView(Contract):
    approver_id: str
    vote: Vote
    decided_at: UtcDatetime
    comment: str


class ApprovalView(Contract):
    approval_id: str
    run_id: str
    action_id: str
    status: ApprovalStatus
    risk_class: RiskClass
    approver_group: str
    required_approvals: int
    action_summary: str
    rationale: str
    evidence: tuple[str, ...]
    requested_by: str
    created_at: UtcDatetime
    expires_at: UtcDatetime
    decisions: tuple[DecisionView, ...]


class DecisionRequest(Contract):
    vote: Vote
    comment: str = Field(default="", max_length=2000)


def approval_view(request: ApprovalRequest, status: ApprovalStatus) -> ApprovalView:
    return ApprovalView(
        approval_id=request.id,
        run_id=request.run_id,
        action_id=request.action_id,
        status=status,
        risk_class=request.risk_class,
        approver_group=request.approver_group,
        required_approvals=request.required_approvals,
        action_summary=request.action_summary,
        rationale=request.rationale,
        evidence=request.evidence,
        requested_by=request.requested_by,
        created_at=request.created_at,
        expires_at=request.expires_at,
        decisions=tuple(DecisionView.model_validate(d.model_dump()) for d in request.decisions),
    )


def approvals_router(service: ApprovalService, auth: Authenticator) -> APIRouter:
    router = APIRouter(prefix="/v1/approvals", tags=["approvals"])

    def caller(authorization: str | None) -> TenantContext:
        return auth.authenticate(authorization)

    def view(request: ApprovalRequest) -> ApprovalView:
        return approval_view(request, service.status_of(request))

    @router.get("", response_model=list[ApprovalView])
    def list_open(authorization: Annotated[str | None, Header()] = None) -> list[ApprovalView]:
        return [view(r) for r in service.list_open(caller(authorization))]

    @router.get("/{approval_id}", response_model=ApprovalView)
    def get_one(
        approval_id: str, authorization: Annotated[str | None, Header()] = None
    ) -> ApprovalView:
        return view(service.get(caller(authorization), approval_id))

    @router.post("/{approval_id}/decision", response_model=ApprovalView)
    def decide(
        approval_id: str,
        body: DecisionRequest,
        authorization: Annotated[str | None, Header()] = None,
    ) -> ApprovalView:
        return view(service.decide(caller(authorization), approval_id, body.vote, body.comment))

    return router
