"""Delegating agent nodes to child runs and reading their verified output."""

from datetime import UTC, datetime

import pytest
from orchestrator_support import CATALOG, PROFILES

from securado.contracts.run import RunState
from securado.contracts.task import Budget, Role, Task
from securado.executor.interface import RunUsage
from securado.executor.memory import InMemoryExecutor
from securado.harness.state import HarnessState
from securado.orchestrator.delegation import (
    ChildStatus,
    DelegationDeps,
    Delegator,
    resolve_inputs,
)

LOGIN = CATALOG.get("suspicious_login")


@pytest.fixture
def executor(ids, clock):
    return InMemoryExecutor(ids, clock)


@pytest.fixture
def delegator(executor, audit, ids, clock):
    return Delegator(DelegationDeps(executor, PROFILES, audit, ids, clock))


@pytest.fixture
def parent(executor, ctx, ids, clock):
    task = Task.new(
        ctx, ids, clock, objective="orchestrate", role=Role.INVESTIGATION, idempotency_key="inc-7"
    )
    run = executor.submit(ctx, task)
    return executor.get(ctx, run.id)


def finish_child(executor, ctx, run_id, output, state=RunState.SUCCEEDED):
    lease = executor.acquire_run(ctx, run_id, "w1", 30)
    record = executor.get(ctx, run_id)
    harness = HarnessState(
        run_id=run_id,
        tenant_id=ctx.tenant_id,
        task_id=record.task.id,
        started_at=datetime(2026, 6, 1, tzinfo=UTC),
        final_answer=None if output is None else "{}",
        final_output=output,
    )
    executor.save_checkpoint(lease, harness.model_dump(mode="json"), RunUsage(steps=1))
    executor.finish(lease, state, "done")


def test_inputs_come_from_state_paths():
    state = {"incident": {"source": "okta"}, "triage": {"priority": "p2"}}
    paths = {"incident": "incident", "priority": "triage.priority", "challenge": "validate"}
    assert resolve_inputs(paths, state) == {"incident": {"source": "okta"}, "priority": "p2"}


def test_delegation_is_bounded_and_idempotent_per_visit(delegator, executor, ctx, parent, audit):
    node = LOGIN.node("triage")
    first = delegator.delegate(ctx, parent, node, 1, {"incident": {"source": "okta"}})
    again = delegator.delegate(ctx, parent, node, 1, {"incident": {"source": "okta"}})
    second_visit = delegator.delegate(ctx, parent, node, 2, {})
    assert first == again != second_visit
    child = executor.get(ctx, first).task
    assert child.role is Role.TRIAGE
    assert child.parent_run_id == parent.run.id
    assert child.budget == PROFILES[Role.TRIAGE].budget
    assert child.inputs == {"incident": {"source": "okta"}}
    delegated = [e for e in audit.read(ctx) if e.action == "orchestrator.delegated"]
    assert len(delegated) == 2


def test_node_budget_overrides_profile(delegator, executor, ctx, parent):
    scope = CATALOG.get("malware_edr").node("scope")
    run_id = delegator.delegate(ctx, parent, scope, 1, {})
    assert executor.get(ctx, run_id).task.budget == scope.budget
    assert scope.budget != Budget()


def test_results_pending_succeeded_and_failed(delegator, executor, ctx, parent):
    node = LOGIN.node("investigate")
    ok = delegator.delegate(ctx, parent, node, 1, {})
    assert delegator.result(ctx, "investigate", ok).status is ChildStatus.PENDING
    finish_child(executor, ctx, ok, {"verdict": "false_positive"})
    result = delegator.result(ctx, "investigate", ok)
    assert (result.status, result.output) == (ChildStatus.SUCCEEDED, {"verdict": "false_positive"})

    bad = delegator.delegate(ctx, parent, node, 2, {})
    finish_child(executor, ctx, bad, None, RunState.FAILED)
    failed = delegator.result(ctx, "investigate", bad)
    assert failed.status is ChildStatus.FAILED and failed.reason == "done"


def test_success_without_verified_output_counts_as_failure(delegator, executor, ctx, parent):
    run_id = delegator.delegate(ctx, parent, LOGIN.node("triage"), 1, {})
    finish_child(executor, ctx, run_id, None)
    result = delegator.result(ctx, "triage", run_id)
    assert result.status is ChildStatus.FAILED
    assert result.reason == "child finished without verified output"


def test_cancel_stops_only_running_children(delegator, executor, ctx, parent):
    done = delegator.delegate(ctx, parent, LOGIN.node("triage"), 1, {})
    finish_child(executor, ctx, done, {"x": 1})
    running = delegator.delegate(ctx, parent, LOGIN.node("investigate"), 1, {})
    delegator.cancel(ctx, [done, running], "orchestrator cancelled")
    assert executor.get(ctx, done).run.state is RunState.SUCCEEDED
    assert executor.get(ctx, running).run.state is RunState.CANCELLED
