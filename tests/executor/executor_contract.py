"""Behaviour every DurableExecutor must have. Run against each implementation."""

from datetime import timedelta
from decimal import Decimal

import pytest

from securado.common.errors import FencingTokenRejectedError, NotFoundError, TenantIsolationError
from securado.common.tenancy import ActorKind, TenantContext
from securado.contracts.run import InvalidTransitionError, RunState
from securado.executor.core import ATTEMPTS_EXHAUSTED, RunNotLeasableError
from securado.executor.interface import RunUsage

LEASE = 30


def other(ctx):
    name = "globex" if ctx.tenant_id != "globex" else "acme"
    return TenantContext(tenant_id=name, actor_id="analyst-2", actor_kind=ActorKind.HUMAN)


def test_submit_is_idempotent_per_tenant_key(executor, ctx, make_task):
    first = executor.submit(ctx, make_task(ctx))
    again = executor.submit(ctx, make_task(ctx))
    assert again.id == first.id
    assert first.state is RunState.QUEUED
    foreign = other(ctx)
    assert executor.submit(foreign, make_task(foreign)).id != first.id


def test_submit_rejects_other_tenants_task(executor, ctx, make_task):
    with pytest.raises(TenantIsolationError):
        executor.submit(other(ctx), make_task(ctx))


def test_acquire_leases_oldest_queued_run(executor, ctx, make_task, clock):
    first = executor.submit(ctx, make_task(ctx, "a"))
    clock.advance(timedelta(seconds=1))
    executor.submit(ctx, make_task(ctx, "b"))
    lease = executor.acquire("w1", LEASE)
    assert lease.run_id == first.id
    assert lease.attempt == 1
    run = executor.get(ctx, first.id).run
    assert run.state is RunState.RUNNING
    assert run.fencing_token == lease.fencing_token == 1
    assert executor.acquire("w2", LEASE).run_id != first.id
    assert executor.acquire("w3", LEASE) is None


def test_checkpoints_are_fenced_and_ordered(executor, ctx, make_task):
    run = executor.submit(ctx, make_task(ctx))
    lease = executor.acquire("w1", LEASE)
    executor.save_checkpoint(lease, {"step": 1}, RunUsage(steps=1, tokens=10))
    cp = executor.save_checkpoint(
        lease, {"step": 2}, RunUsage(steps=2, tokens=25, cost_usd=Decimal("0.01"))
    )
    assert cp.seq == 1
    assert executor.latest_checkpoint(ctx, run.id).payload == {"step": 2}
    stored = executor.get(ctx, run.id).run
    assert (stored.steps, stored.tokens, stored.cost_usd) == (2, 25, Decimal("0.01"))
    assert stored.checkpoint_id == cp.id


def test_heartbeat_extends_lease(executor, ctx, make_task, clock):
    executor.submit(ctx, make_task(ctx))
    lease = executor.acquire("w1", LEASE)
    clock.advance(timedelta(seconds=20))
    lease = executor.heartbeat(lease, LEASE)
    clock.advance(timedelta(seconds=20))
    executor.save_checkpoint(lease, {}, RunUsage())
    assert executor.acquire("w2", LEASE) is None


def test_crashed_worker_loses_authority_and_run_resumes(executor, ctx, make_task, clock):
    run = executor.submit(ctx, make_task(ctx))
    old = executor.acquire("w1", LEASE)
    executor.save_checkpoint(old, {"step": 1}, RunUsage(steps=1))
    clock.advance(timedelta(seconds=LEASE))
    with pytest.raises(FencingTokenRejectedError):
        executor.save_checkpoint(old, {"step": 2}, RunUsage(steps=2))
    new = executor.acquire("w2", LEASE)
    assert new.run_id == run.id
    assert new.attempt == 2
    assert new.fencing_token > old.fencing_token
    assert executor.latest_checkpoint(ctx, run.id).payload == {"step": 1}
    with pytest.raises(FencingTokenRejectedError):
        executor.heartbeat(old, LEASE)
    with pytest.raises(FencingTokenRejectedError):
        executor.finish(old, RunState.SUCCEEDED, "late")
    assert executor.finish(new, RunState.SUCCEEDED, "done").state is RunState.SUCCEEDED


def test_attempts_are_bounded(executor, ctx, make_task, clock):
    run = executor.submit(ctx, make_task(ctx, max_retries=1))
    for _ in range(2):
        assert executor.acquire("w", LEASE) is not None
        clock.advance(timedelta(seconds=LEASE))
    assert executor.acquire("w", LEASE) is None
    stored = executor.get(ctx, run.id).run
    assert stored.state is RunState.FAILED
    assert stored.state_reason == ATTEMPTS_EXHAUSTED


def test_cancel_revokes_the_worker(executor, ctx, make_task):
    run = executor.submit(ctx, make_task(ctx))
    lease = executor.acquire("w1", LEASE)
    cancelled = executor.cancel(ctx, run.id, "analyst took over")
    assert cancelled.state is RunState.CANCELLED
    with pytest.raises(FencingTokenRejectedError):
        executor.save_checkpoint(lease, {}, RunUsage())
    with pytest.raises(InvalidTransitionError):
        executor.cancel(ctx, run.id, "again")
    assert executor.acquire("w2", LEASE) is None


def test_approval_wait_releases_and_resumes(executor, ctx, make_task):
    run = executor.submit(ctx, make_task(ctx))
    lease = executor.acquire("w1", LEASE)
    executor.save_checkpoint(lease, {"waiting": True}, RunUsage(steps=3))
    waiting = executor.finish(lease, RunState.WAITING_APPROVAL, "needs soc-l2")
    assert waiting.state is RunState.WAITING_APPROVAL
    assert executor.acquire("w2", LEASE) is None
    executor.resume_waiting(ctx, run.id)
    resumed = executor.acquire("w2", LEASE)
    assert resumed.run_id == run.id
    assert executor.latest_checkpoint(ctx, run.id).payload == {"waiting": True}


def test_worker_cannot_cancel_or_queue_via_finish(executor, ctx, make_task):
    executor.submit(ctx, make_task(ctx))
    lease = executor.acquire("w1", LEASE)
    for target in (RunState.CANCELLED, RunState.QUEUED, RunState.SUPERSEDED):
        with pytest.raises(RunNotLeasableError):
            executor.finish(lease, target, "nope")


def test_other_tenant_sees_nothing(executor, ctx, make_task):
    run = executor.submit(ctx, make_task(ctx))
    foreign = other(ctx)
    for call in (
        lambda: executor.get(foreign, run.id),
        lambda: executor.cancel(foreign, run.id, "x"),
        lambda: executor.latest_checkpoint(foreign, run.id),
    ):
        with pytest.raises(NotFoundError):
            call()


def test_count_active_is_per_tenant(executor, ctx, make_task):
    other = TenantContext(tenant_id="globex", actor_id="a", actor_kind=ActorKind.HUMAN)
    first = executor.submit(ctx, make_task(ctx))
    executor.submit(ctx, make_task(ctx, key="second"))
    executor.submit(other, make_task(other))
    assert executor.count_active(ctx) == 2
    executor.cancel(ctx, first.id, "done")
    assert executor.count_active(ctx) == 1
    assert executor.count_active(other) == 1


def test_acquire_run_leases_that_run_only(executor, ctx, make_task):
    older = executor.submit(ctx, make_task(ctx, key="older"))
    target = executor.submit(ctx, make_task(ctx, key="target"))
    lease = executor.acquire_run(ctx, target.id, "mcp:s1", LEASE)
    assert lease.run_id == target.id
    assert executor.acquire("w1", LEASE).run_id == older.id
    with pytest.raises(RunNotLeasableError):
        executor.acquire_run(ctx, target.id, "mcp:s2", LEASE)
    other = TenantContext(tenant_id="globex", actor_id="a", actor_kind=ActorKind.HUMAN)
    with pytest.raises(NotFoundError):
        executor.acquire_run(other, target.id, "x", LEASE)


# --- parent and child runs (orchestrator delegation, ADR-0020) -------------


def child_task(ctx, make_task, parent_id, key):
    return make_task(ctx, key).model_copy(update={"parent_run_id": parent_id})


def parent_with_children(executor, ctx, make_task, n=2):
    parent = executor.submit(ctx, make_task(ctx, "parent"))
    lease = executor.acquire("orchestrator", LEASE)
    assert lease.run_id == parent.id
    kids = [executor.submit(ctx, child_task(ctx, make_task, parent.id, f"c{i}")) for i in range(n)]
    return lease, kids


def test_parent_waits_until_a_child_ends(executor, ctx, make_task):
    lease, (a, b) = parent_with_children(executor, ctx, make_task)
    parked = executor.wait_for_children(lease, [a.id, b.id], "waiting for triage")
    assert parked.state is RunState.WAITING_CHILDREN
    with pytest.raises(FencingTokenRejectedError):
        executor.heartbeat(lease, LEASE)
    child = executor.acquire("w1", LEASE)
    assert child.run_id == a.id  # the parked parent is not claimable
    executor.finish(child, RunState.SUCCEEDED, "done")
    woken = executor.get(ctx, lease.run_id)
    assert woken.run.state is RunState.QUEUED
    assert woken.attempts == 0
    assert executor.acquire("orchestrator", LEASE).run_id == lease.run_id


def test_no_wait_when_a_child_already_ended(executor, ctx, make_task):
    lease, (a, b) = parent_with_children(executor, ctx, make_task)
    executor.cancel(ctx, a.id, "not needed")
    still = executor.wait_for_children(lease, [a.id, b.id], "waiting")
    assert still.state is RunState.RUNNING
    assert executor.heartbeat(lease, LEASE).run_id == lease.run_id


def test_cancelled_or_failed_child_wakes_parent(executor, ctx, make_task):
    lease, (a, _b) = parent_with_children(executor, ctx, make_task)
    executor.wait_for_children(lease, [a.id], "waiting")
    executor.cancel(ctx, a.id, "analyst stopped it")
    assert executor.get(ctx, lease.run_id).run.state is RunState.QUEUED


def test_only_own_children_can_be_awaited(executor, ctx, make_task):
    lease, _kids = parent_with_children(executor, ctx, make_task)
    stranger = executor.submit(ctx, make_task(ctx, "stranger"))
    with pytest.raises(RunNotLeasableError):
        executor.wait_for_children(lease, [stranger.id], "waiting")
    with pytest.raises(NotFoundError):
        executor.wait_for_children(lease, ["run_" + "0" * 26], "waiting")


def test_waiting_parent_can_be_cancelled(executor, ctx, make_task):
    lease, (a, _b) = parent_with_children(executor, ctx, make_task)
    executor.wait_for_children(lease, [a.id], "waiting")
    assert executor.cancel(ctx, lease.run_id, "stop").state is RunState.CANCELLED
    child = executor.acquire("w1", LEASE)
    executor.finish(child, RunState.SUCCEEDED, "done")
    assert executor.get(ctx, lease.run_id).run.state is RunState.CANCELLED
