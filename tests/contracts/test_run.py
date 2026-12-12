from datetime import UTC, datetime, timedelta
from decimal import Decimal

import pytest
from hypothesis import given
from hypothesis import strategies as st

from securado.common.clock import FrozenClock
from securado.common.errors import FencingTokenRejectedError
from securado.common.ids import IdPrefix, SequentialIdFactory
from securado.common.tenancy import ActorKind, TenantContext
from securado.contracts.run import (
    TERMINAL_STATES,
    TRANSITIONS,
    InvalidTransitionError,
    Run,
    RunState,
    can_transition,
)
from securado.contracts.task import Budget, Role, Task


@pytest.fixture
def run(ctx, ids, clock):
    return Run.new(ctx, ids, clock, task_id=ids.new(IdPrefix.TASK))


def test_task_defaults_and_budget(ctx, ids, clock):
    task = Task.new(
        ctx, ids, clock, objective="Triage alert", role=Role.TRIAGE, idempotency_key="k1"
    )
    assert task.budget == Budget()
    with pytest.raises(ValueError):
        Budget(max_steps=0)


def test_happy_path_bumps_fencing_token(run, clock):
    r = run.transition(RunState.RUNNING, at=clock.now())
    r = r.transition(RunState.WAITING_APPROVAL, at=clock.now())
    r = r.transition(RunState.RUNNING, at=clock.now())
    r = r.transition(RunState.SUCCEEDED, at=clock.now(), reason="final answer")
    assert r.fencing_token == 4
    assert r.is_terminal
    assert r.state_reason == "final answer"


def test_illegal_transition_raises(run, clock):
    with pytest.raises(InvalidTransitionError):
        run.transition(RunState.SUCCEEDED, at=clock.now())


def test_cancel_revokes_old_token(run, clock):
    running = run.transition(RunState.RUNNING, at=clock.now())
    running.check_fencing(running.fencing_token)
    cancelled = running.transition(RunState.CANCELLED, at=clock.now())
    for token in (running.fencing_token, cancelled.fencing_token):
        with pytest.raises(FencingTokenRejectedError):
            cancelled.check_fencing(token)


def test_usage_only_while_running(run, clock):
    with pytest.raises(InvalidTransitionError):
        run.record_usage(steps=1)
    r = run.transition(RunState.RUNNING, at=clock.now())
    r = r.record_usage(steps=1, tokens=500, cost_usd=Decimal("0.01"))
    r = r.record_usage(steps=1, tokens=250, cost_usd=Decimal("0.02"))
    assert (r.steps, r.tokens, r.cost_usd) == (2, 750, Decimal("0.03"))


def test_terminal_states_have_no_exits():
    for state in TERMINAL_STATES:
        assert TRANSITIONS[state] == frozenset()
    assert set(TRANSITIONS) == set(RunState)


@given(st.lists(st.sampled_from(list(RunState)), max_size=30))
def test_random_walks_respect_the_state_machine(targets):
    ids, clock = SequentialIdFactory(), FrozenClock(datetime(2026, 1, 1, tzinfo=UTC))
    ctx = TenantContext(tenant_id="acme", actor_id="sys", actor_kind=ActorKind.SYSTEM)
    run = Run.new(ctx, ids, clock, task_id=ids.new(IdPrefix.TASK))
    for target in targets:
        clock.advance(timedelta(seconds=1))
        before = run
        if can_transition(run.state, target):
            run = run.transition(target, at=clock.now())
            assert run.fencing_token == before.fencing_token + 1
            assert run.state is target
        else:
            with pytest.raises(InvalidTransitionError):
                run.transition(target, at=clock.now())
        if before.is_terminal:
            assert run == before
