"""Approval service: open, decide, expire and resume (spec section 9, ADR-0013).

The harness opens a request when policy says REQUIRE_APPROVAL; the run then
parks in WAITING_APPROVAL. A human in the named approver group decides.
Once a request is resolved (approved, rejected or expired) the run is put
back in the queue; the harness reads the outcome on resume (Batch 3).
``sweep`` handles expiries and any resume that could not happen at decision
time (for example, the run had not parked yet).
"""

from dataclasses import dataclass
from datetime import timedelta

from pydantic import Field, JsonValue

from securado.approvals.interface import ActionStore, ApprovalStore
from securado.audit.writer import AuditSink
from securado.common.clock import Clock
from securado.common.errors import PolicyDeniedError, ValidationFailedError
from securado.common.ids import IdFactory
from securado.common.tenancy import ActorKind, TenantContext
from securado.contracts.action import ActionRecord, Stamp
from securado.contracts.approval import ApprovalRequest, ApprovalStatus, ApproverDecision, Vote
from securado.contracts.base import Contract
from securado.contracts.run import InvalidTransitionError, RunState
from securado.contracts.tool_call import RiskClass
from securado.executor.interface import DurableExecutor

SCOPE_DECIDE = "approvals:decide"
SCOPE_READ = "approvals:read"
GROUP_SCOPE_PREFIX = "approver:"
SWEEPER_ID = "system:approval-sweeper"


class ApprovalConfig(Contract):
    ttl_minutes: dict[RiskClass, int] = Field(
        default_factory=lambda: {
            RiskClass.LOW_WRITE: 240,
            RiskClass.HIGH_WRITE: 60,
            RiskClass.DESTRUCTIVE: 30,
        }
    )
    default_ttl_minutes: int = Field(default=60, ge=1, le=7 * 24 * 60)

    def ttl(self, risk: RiskClass) -> timedelta:
        return timedelta(minutes=self.ttl_minutes.get(risk, self.default_ttl_minutes))


class ProposedAction(Contract):
    """What the agent wants to run, as the harness saw it. Never model text."""

    run_id: str
    tool_name: str
    args_hash: str
    risk_class: RiskClass
    idempotency_key: str
    summary: str = Field(min_length=1, max_length=2000)
    rationale: str = Field(min_length=1, max_length=4000)
    evidence: tuple[str, ...] = ()


@dataclass(frozen=True)
class ApprovalDeps:
    approvals: ApprovalStore
    actions: ActionStore
    executor: DurableExecutor
    audit: AuditSink
    ids: IdFactory
    clock: Clock
    config: ApprovalConfig


def _require_read(ctx: TenantContext) -> None:
    if not ctx.has_scope(SCOPE_READ):
        raise PolicyDeniedError(f"missing scope {SCOPE_READ}", details={"scope": SCOPE_READ})


def can_decide(ctx: TenantContext, group: str) -> bool:
    return (
        ctx.actor_kind is ActorKind.HUMAN
        and ctx.has_scope(SCOPE_DECIDE)
        and ctx.has_scope(GROUP_SCOPE_PREFIX + group)
    )


class ApprovalService:
    def __init__(self, deps: ApprovalDeps) -> None:
        self._d = deps

    def open(
        self, ctx: TenantContext, proposed: ProposedAction, *, group: str, required: int
    ) -> tuple[ActionRecord, ApprovalRequest]:
        """Record the requested action and its approval request (idempotent)."""
        now = self._d.clock.now()
        stamp = Stamp(actor_id=ctx.actor_id, actor_kind=ctx.actor_kind, at=now)
        action = self._d.actions.record(
            ctx,
            ActionRecord.new(
                ctx,
                self._d.ids,
                self._d.clock,
                run_id=proposed.run_id,
                tool_name=proposed.tool_name,
                args_hash=proposed.args_hash,
                risk_class=proposed.risk_class,
                idempotency_key=proposed.idempotency_key,
                requested=stamp,
            ),
        )
        request = self._d.approvals.create(
            ctx,
            ApprovalRequest.new(
                ctx,
                self._d.ids,
                self._d.clock,
                run_id=proposed.run_id,
                action_id=action.id,
                requested_by=ctx.actor_id,
                action_summary=proposed.summary,
                rationale=proposed.rationale,
                evidence=proposed.evidence,
                risk_class=proposed.risk_class,
                approver_group=group,
                required_approvals=max(1, required),
                expires_at=now + self._d.config.ttl(proposed.risk_class),
            ),
        )
        self._audit(ctx, "approval.requested", request, {"action_id": action.id, "group": group})
        return action, request

    def decide(
        self, ctx: TenantContext, approval_id: str, vote: Vote, comment: str = ""
    ) -> ApprovalRequest:
        request = self._d.approvals.get(ctx, approval_id)
        if not can_decide(ctx, request.approver_group):
            raise PolicyDeniedError(
                "not an approver for this group", details={"group": request.approver_group}
            )
        now = self._d.clock.now()
        if request.status(now) is not ApprovalStatus.PENDING:
            raise ValidationFailedError(
                "approval is no longer pending", details={"id": approval_id}
            )
        decision = ApproverDecision(
            approver_id=ctx.actor_id, vote=vote, decided_at=now, comment=comment
        )
        updated = self._d.approvals.decide(ctx, approval_id, decision)
        self._audit(
            ctx, "approval.decided", updated, {"vote": vote.value, "approver": ctx.actor_id}
        )
        if updated.status(now) is not ApprovalStatus.PENDING:
            self._resolve(ctx, updated)
        return updated

    def list_open(self, ctx: TenantContext) -> list[ApprovalRequest]:
        _require_read(ctx)
        return self._d.approvals.list_open(ctx, self._d.clock.now())

    def get(self, ctx: TenantContext, approval_id: str) -> ApprovalRequest:
        _require_read(ctx)
        return self._d.approvals.get(ctx, approval_id)

    def status_of(self, request: ApprovalRequest) -> ApprovalStatus:
        return request.status(self._d.clock.now())

    def status(self, ctx: TenantContext, approval_id: str) -> ApprovalStatus:
        return self._d.approvals.get(ctx, approval_id).status(self._d.clock.now())

    def sweep(self, limit: int = 100) -> int:
        """Resume runs for resolved requests (expiries included). Returns how many."""
        handled = 0
        for request in self._d.approvals.due(self._d.clock.now(), limit):
            ctx = TenantContext(
                tenant_id=request.tenant_id, actor_id=SWEEPER_ID, actor_kind=ActorKind.SYSTEM
            )
            if request.status(self._d.clock.now()) is ApprovalStatus.EXPIRED:
                self._audit(ctx, "approval.expired", request, {})
            handled += self._resolve(ctx, request)
        return handled

    def _resolve(self, ctx: TenantContext, request: ApprovalRequest) -> int:
        """Stamp the action if approved, wake the run, then mark handled."""
        now = self._d.clock.now()
        if request.status(now) is ApprovalStatus.APPROVED:
            self._stamp_approved(ctx, request)
        run = self._d.executor.get(ctx, request.run_id).run
        if run.state is RunState.WAITING_APPROVAL:
            try:
                self._d.executor.resume_waiting(ctx, request.run_id)
            except InvalidTransitionError:
                return 0
        elif not run.is_terminal:
            return 0  # not parked yet; the sweeper tries again later
        self._d.approvals.mark_handled(ctx, request.id, now)
        return 1

    def _stamp_approved(self, ctx: TenantContext, request: ApprovalRequest) -> None:
        action = self._d.actions.get(ctx, request.action_id)
        if action.approved is not None:
            return
        last = [d for d in request.decisions if d.vote is Vote.APPROVE][-1]
        stamp = Stamp(actor_id=last.approver_id, actor_kind=ActorKind.HUMAN, at=last.decided_at)
        self._d.actions.update(ctx, action.evolve(approved=stamp, approval_id=request.id))

    def _audit(
        self, ctx: TenantContext, action: str, request: ApprovalRequest, extra: dict[str, JsonValue]
    ) -> None:
        payload: dict[str, JsonValue] = {
            "approval_id": request.id,
            "status": request.status(self._d.clock.now()).value,
            "risk_class": request.risk_class.value,
        }
        self._d.audit.append(ctx, action=action, payload=payload | extra, run_id=request.run_id)
