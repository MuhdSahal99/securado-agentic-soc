from datetime import timedelta

import pytest

from securado.approvals.memory import InMemoryActionStore, InMemoryApprovalStore
from securado.audit.writer import InMemoryAuditSink, verify_chain
from securado.common.errors import PolicyDeniedError, ValidationFailedError
from securado.common.tenancy import ActorKind, TenantContext
from securado.contracts.approval import ApprovalStatus, Vote
from securado.contracts.run import RunState
from securado.contracts.task import Role, Task
from securado.contracts.tool_call import RiskClass
from securado.executor.memory import InMemoryExecutor
from securado.harness.approvals import (
    ApprovalConfig,
    ApprovalDeps,
    ApprovalService,
    ProposedAction,
)

AGENT = TenantContext(tenant_id="acme", actor_id="agent:w1", actor_kind=ActorKind.AGENT)


def approver(name, group="soc-l3", tenant="acme"):
    scopes = frozenset({"approvals:decide", f"approver:{group}"})
    return TenantContext(tenant_id=tenant, actor_id=name, actor_kind=ActorKind.HUMAN, scopes=scopes)


class Rig:
    def __init__(self, ids, clock):
        self.clock = clock
        self.executor = InMemoryExecutor(ids, clock)
        self.approvals = InMemoryApprovalStore()
        self.actions = InMemoryActionStore()
        self.audit = InMemoryAuditSink(ids, clock)
        self.service = ApprovalService(
            ApprovalDeps(
                self.approvals,
                self.actions,
                self.executor,
                self.audit,
                ids,
                clock,
                ApprovalConfig(),
            )
        )
        task = Task.new(
            AGENT, ids, clock, objective="contain", role=Role.INVESTIGATION, idempotency_key="t1"
        )
        self.run = self.executor.submit(AGENT, task)
        self.lease = self.executor.acquire("w1")

    def park(self):
        self.executor.finish(self.lease, RunState.WAITING_APPROVAL, "approval required")

    def open(self, required=1, key="k1"):
        proposed = ProposedAction(
            run_id=self.run.id,
            tool_name="response.isolate_host",
            args_hash="a" * 64,
            risk_class=RiskClass.DESTRUCTIVE,
            idempotency_key=key,
            summary="Isolate ws-042",
            rationale="Ransomware beacon to known C2",
        )
        return self.service.open(AGENT, proposed, group="soc-l3", required=required)

    def state(self):
        return self.executor.get(AGENT, self.run.id).run.state


@pytest.fixture
def rig(ids, clock):
    return Rig(ids, clock)


def test_open_is_idempotent_and_audited(rig):
    action, request = rig.open()
    again_action, again_request = rig.open()
    assert (again_action.id, again_request.id) == (action.id, request.id)
    assert request.requested_by == "agent:w1"
    assert request.expires_at - request.created_at == timedelta(minutes=30)
    assert [e.action for e in rig.audit.read(AGENT)].count("approval.requested") == 2


def test_approve_stamps_action_and_resumes_run(rig):
    action, request = rig.open()
    rig.park()
    decided = rig.service.decide(approver("lead-1"), request.id, Vote.APPROVE, "confirmed C2")
    assert decided.status(rig.clock.now()) is ApprovalStatus.APPROVED
    stamped = rig.actions.get(AGENT, action.id)
    assert stamped.approved.actor_id == "lead-1"
    assert stamped.approval_id == request.id
    assert rig.state() is RunState.QUEUED
    assert rig.approvals.due(rig.clock.now()) == []
    assert verify_chain(rig.audit.read(AGENT)).ok


def test_two_person_rule(rig):
    action, request = rig.open(required=2)
    rig.park()
    rig.service.decide(approver("lead-1"), request.id, Vote.APPROVE)
    assert rig.state() is RunState.WAITING_APPROVAL
    assert rig.actions.get(AGENT, action.id).approved is None
    with pytest.raises(ValidationFailedError):
        rig.service.decide(approver("lead-1"), request.id, Vote.APPROVE)
    rig.service.decide(approver("lead-2"), request.id, Vote.APPROVE)
    assert rig.state() is RunState.QUEUED
    assert rig.actions.get(AGENT, action.id).approved.actor_id == "lead-2"


def test_reject_resumes_without_stamp(rig):
    action, request = rig.open()
    rig.park()
    rig.service.decide(approver("lead-1"), request.id, Vote.REJECT, "host is the CFO's laptop")
    assert rig.state() is RunState.QUEUED
    assert rig.actions.get(AGENT, action.id).approved is None


@pytest.mark.parametrize(
    "who",
    [
        approver("lead-1", group="soc-l2"),
        approver("lead-1").model_copy(update={"scopes": frozenset({"approver:soc-l3"})}),
        approver("bot").model_copy(update={"actor_kind": ActorKind.AGENT}),
        approver("bot").model_copy(update={"actor_kind": ActorKind.SYSTEM}),
    ],
)
def test_only_humans_in_the_group_decide(rig, who):
    _, request = rig.open()
    with pytest.raises(PolicyDeniedError):
        rig.service.decide(who, request.id, Vote.APPROVE)


def test_agent_cannot_approve_its_own_request_even_with_scopes(rig):
    _, request = rig.open()
    sneaky = approver("agent:w1")
    with pytest.raises(ValidationFailedError):
        rig.service.decide(sneaky, request.id, Vote.APPROVE)


def test_other_tenant_cannot_decide(rig):
    _, request = rig.open()
    with pytest.raises(Exception, match="not found"):
        rig.service.decide(approver("lead-1", tenant="globex"), request.id, Vote.APPROVE)


def test_expiry_is_swept_and_run_resumed(rig):
    action, request = rig.open()
    rig.park()
    assert rig.service.sweep() == 0
    rig.clock.advance(timedelta(minutes=31))
    with pytest.raises(ValidationFailedError):
        rig.service.decide(approver("lead-1"), request.id, Vote.APPROVE)
    assert rig.service.sweep() == 1
    assert rig.state() is RunState.QUEUED
    assert rig.actions.get(AGENT, action.id).approved is None
    assert "approval.expired" in [e.action for e in rig.audit.read(AGENT)]
    assert rig.service.sweep() == 0


def test_decision_before_run_parks_is_picked_up_by_sweep(rig):
    _, request = rig.open()
    rig.service.decide(approver("lead-1"), request.id, Vote.APPROVE)
    assert rig.state() is RunState.RUNNING
    assert len(rig.approvals.due(rig.clock.now())) == 1
    rig.park()
    assert rig.service.sweep() == 1
    assert rig.state() is RunState.QUEUED


def test_cancelled_run_is_closed_out(rig):
    _, request = rig.open()
    rig.executor.cancel(AGENT, rig.run.id, "analyst took over")
    rig.service.decide(approver("lead-1"), request.id, Vote.APPROVE)
    assert rig.approvals.due(rig.clock.now()) == []
    assert rig.state() is RunState.CANCELLED
