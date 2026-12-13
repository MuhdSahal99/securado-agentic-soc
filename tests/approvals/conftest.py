from datetime import UTC, datetime, timedelta

import pytest

from securado.approvals.memory import InMemoryActionStore, InMemoryApprovalStore
from securado.common.clock import FrozenClock
from securado.common.ids import IdPrefix, SequentialIdFactory
from securado.common.tenancy import ActorKind, TenantContext
from securado.contracts.action import ActionRecord, Stamp
from securado.contracts.approval import ApprovalRequest, ApproverDecision, Vote
from securado.contracts.tool_call import RiskClass


def tenant(tenant_id):
    return TenantContext(tenant_id=tenant_id, actor_id="agent:w1", actor_kind=ActorKind.AGENT)


@pytest.fixture
def clock():
    return FrozenClock(datetime(2026, 6, 1, 12, tzinfo=UTC))


@pytest.fixture
def ids():
    return SequentialIdFactory()


@pytest.fixture
def ctx():
    return tenant("acme")


@pytest.fixture
def approvals():
    return InMemoryApprovalStore()


@pytest.fixture
def actions():
    return InMemoryActionStore()


@pytest.fixture
def make_request(ids, clock):
    def make(ctx, *, run_id=None, action_id=None, required=1, ttl=timedelta(hours=1)):
        return ApprovalRequest.new(
            ctx,
            ids,
            clock,
            run_id=run_id or ids.new(IdPrefix.RUN),
            action_id=action_id or ids.new(IdPrefix.ACTION),
            requested_by=ctx.actor_id,
            action_summary="Isolate host ws-042",
            rationale="Ransomware beacon",
            risk_class=RiskClass.DESTRUCTIVE,
            approver_group="soc-l2",
            required_approvals=required,
            expires_at=clock.now() + ttl,
        )

    return make


@pytest.fixture
def vote(clock):
    def make(who, choice=Vote.APPROVE):
        return ApproverDecision(approver_id=who, vote=choice, decided_at=clock.now())

    return make


@pytest.fixture
def make_action(ids, clock):
    def make(ctx, *, run_id=None, key="k1"):
        return ActionRecord.new(
            ctx,
            ids,
            clock,
            run_id=run_id or ids.new(IdPrefix.RUN),
            tool_name="response.isolate_host",
            args_hash="a" * 64,
            risk_class=RiskClass.DESTRUCTIVE,
            idempotency_key=key,
            requested=Stamp(actor_id=ctx.actor_id, actor_kind=ctx.actor_kind, at=clock.now()),
        )

    return make
