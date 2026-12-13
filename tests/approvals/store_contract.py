"""Shared behaviour of every ApprovalStore and ActionStore implementation."""

from datetime import timedelta

import pytest
from conftest import tenant

from securado.common.errors import NotFoundError, TenantIsolationError, ValidationFailedError
from securado.common.tenancy import ActorKind
from securado.contracts.action import Stamp
from securado.contracts.approval import ApprovalStatus, Vote


def test_create_is_idempotent_per_action(approvals, ctx, make_request):
    first = approvals.create(ctx, make_request(ctx))
    again = approvals.create(ctx, make_request(ctx, action_id=first.action_id))
    assert again.id == first.id
    assert approvals.get(ctx, first.id) == first


def test_other_tenant_sees_nothing(approvals, ctx, make_request, clock):
    request = approvals.create(ctx, make_request(ctx))
    other = tenant("globex")
    with pytest.raises(NotFoundError):
        approvals.get(other, request.id)
    with pytest.raises(NotFoundError):
        approvals.decide(other, request.id, None)
    assert approvals.list_open(other, clock.now()) == []
    with pytest.raises(TenantIsolationError):
        approvals.create(other, make_request(ctx))


def test_decisions_and_two_person_rule(approvals, ctx, make_request, vote, clock):
    request = approvals.create(ctx, make_request(ctx, required=2))
    after_one = approvals.decide(ctx, request.id, vote("lead-1"))
    assert after_one.status(clock.now()) is ApprovalStatus.PENDING
    with pytest.raises(ValidationFailedError):
        approvals.decide(ctx, request.id, vote("lead-1"))
    done = approvals.decide(ctx, request.id, vote("lead-2"))
    assert done.status(clock.now()) is ApprovalStatus.APPROVED
    with pytest.raises(ValidationFailedError):
        approvals.decide(ctx, request.id, vote("lead-3"))
    assert approvals.get(ctx, request.id) == done


def test_requester_cannot_approve(approvals, ctx, make_request, vote):
    request = approvals.create(ctx, make_request(ctx))
    with pytest.raises(ValidationFailedError):
        approvals.decide(ctx, request.id, vote(ctx.actor_id))


def test_open_due_and_handled(approvals, ctx, make_request, vote, clock):
    approved = approvals.create(ctx, make_request(ctx))
    rejected = approvals.create(ctx, make_request(ctx))
    expiring = approvals.create(ctx, make_request(ctx, ttl=timedelta(minutes=5)))
    waiting = approvals.create(ctx, make_request(ctx))
    approvals.decide(ctx, approved.id, vote("lead-1"))
    approvals.decide(ctx, rejected.id, vote("lead-1", Vote.REJECT))
    assert [r.id for r in approvals.list_open(ctx, clock.now())] == [expiring.id, waiting.id]
    assert [r.id for r in approvals.due(clock.now())] == [approved.id, rejected.id]
    clock.advance(timedelta(minutes=10))
    assert [r.id for r in approvals.due(clock.now())] == [approved.id, rejected.id, expiring.id]
    approvals.mark_handled(ctx, approved.id, clock.now())
    assert [r.id for r in approvals.due(clock.now(), limit=1)] == [rejected.id]
    assert [r.id for r in approvals.list_open(ctx, clock.now())] == [waiting.id]


def test_for_run(approvals, ctx, make_request, ids):
    first = approvals.create(ctx, make_request(ctx))
    approvals.create(ctx, make_request(ctx))
    assert [r.id for r in approvals.for_run(ctx, first.run_id)] == [first.id]


def test_action_record_idempotent_and_staged(actions, ctx, make_action, clock):
    action = actions.record(ctx, make_action(ctx))
    assert actions.record(ctx, make_action(ctx)).id == action.id
    human = Stamp(actor_id="lead-1", actor_kind=ActorKind.HUMAN, at=clock.now())
    approved = action.evolve(approved=human, approval_id="apr_01HZZZZZZZZZZZZZZZZZZZZZZZ")
    assert actions.update(ctx, approved) == approved
    assert actions.get(ctx, action.id).approved == human
    assert [a.id for a in actions.for_run(ctx, action.run_id)] == [action.id]


def test_action_stages_are_final(actions, ctx, make_action, clock):
    action = actions.record(ctx, make_action(ctx))
    human = Stamp(actor_id="lead-1", actor_kind=ActorKind.HUMAN, at=clock.now())
    actions.update(ctx, action.evolve(approved=human, approval_id="apr_01HZZZZZZZZZZZZZZZZZZZZZZZ"))
    with pytest.raises(ValidationFailedError):
        actions.update(ctx, action)
    with pytest.raises(ValidationFailedError):
        actions.update(ctx, actions.get(ctx, action.id).evolve(args_hash="b" * 64))


def test_action_other_tenant(actions, ctx, make_action):
    action = actions.record(ctx, make_action(ctx))
    with pytest.raises(NotFoundError):
        actions.get(tenant("globex"), action.id)
