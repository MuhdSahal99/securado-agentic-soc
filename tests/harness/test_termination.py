from decimal import Decimal

import pytest

from securado.common.ids import IdPrefix
from securado.contracts.run import RunState
from securado.contracts.task import Budget
from securado.harness.budgets import BudgetKind, BudgetUsage
from securado.harness.policy import Decision
from securado.harness.state import StepRecord, ToolRecord, ToolStatus
from securado.harness.termination import StallConfig, StopReason, check

BUDGET = Budget(max_steps=50, max_tool_calls=100)


def tool_step(index, args_hash="a" * 64, evidence=(), name="evidence.query"):
    record = ToolRecord(
        tool_use_id=f"t{index}",
        tool_name=name,
        args_hash=args_hash,
        decision=Decision.ALLOW,
        rule_id="read.auto-allow",
        status=ToolStatus.SUCCESS,
        evidence_ids=evidence,
    )
    return StepRecord(index=index, tool_results=(record,))


def add_steps(state, steps):
    for step in steps:
        state = state.with_step(step, state.usage.charge(steps=1))
    return state


def test_running_state_continues(empty_state):
    assert check(empty_state, BUDGET, 0) is None


def test_cancel_wins_over_everything(empty_state):
    state = empty_state.model_copy(update={"final_answer": "done"})
    got = check(state, BUDGET, 10_000, cancelled=True)
    assert got.reason is StopReason.CANCELLED
    assert got.run_state is RunState.CANCELLED


def test_final_answer_succeeds(empty_state):
    got = check(empty_state.model_copy(update={"final_answer": "ok"}), BUDGET, 0)
    assert got.reason is StopReason.FINAL_ANSWER
    assert got.run_state is RunState.SUCCEEDED


def test_budget_stop_fails_and_escalates(empty_state):
    state = empty_state.model_copy(update={"usage": BudgetUsage(cost_usd=Decimal(5))})
    got = check(state, BUDGET, 0)
    assert got.reason is StopReason.BUDGET
    assert got.budget_kind is BudgetKind.COST
    assert got.run_state is RunState.FAILED
    assert got.escalate


def test_identical_calls_are_a_loop(ids, empty_state):
    evidence = [(ids.new(IdPrefix.EVIDENCE),) for _ in range(3)]
    state = add_steps(empty_state, [tool_step(i, evidence=evidence[i]) for i in range(2)])
    assert check(state, BUDGET, 0) is None
    state = add_steps(state, [tool_step(2, evidence=evidence[2])])
    got = check(state, BUDGET, 0)
    assert got.reason is StopReason.LOOP_DETECTED
    assert got.escalate


def test_different_args_are_not_a_loop(ids, empty_state):
    steps = [
        tool_step(i, args_hash=str(i) * 64, evidence=(ids.new(IdPrefix.EVIDENCE),))
        for i in range(6)
    ]
    assert check(add_steps(empty_state, steps), BUDGET, 0) is None


def test_no_new_evidence_is_a_stall(ids, empty_state):
    seen = ids.new(IdPrefix.EVIDENCE)
    config = StallConfig(no_new_evidence_steps=3)
    steps = [tool_step(0, args_hash="0" * 64, evidence=(seen,))]
    steps += [tool_step(i, args_hash=str(i) * 64, evidence=(seen,)) for i in range(1, 3)]
    state = add_steps(empty_state, steps)
    assert check(state, BUDGET, 0, stall=config) is None
    state = add_steps(state, [tool_step(3, args_hash="3" * 64)])
    got = check(state, BUDGET, 0, stall=config)
    assert got.reason is StopReason.STALLED
    assert got.run_state is RunState.FAILED


def test_evidence_ids_are_deduplicated_in_order(ids, empty_state):
    a, b = ids.new(IdPrefix.EVIDENCE), ids.new(IdPrefix.EVIDENCE)
    state = add_steps(empty_state, [tool_step(0, evidence=(a, b)), tool_step(1, evidence=(b,))])
    assert state.evidence_ids == (a, b)


def test_steps_must_be_appended_in_order(empty_state):
    with pytest.raises(ValueError, match="out of order"):
        empty_state.with_step(StepRecord(index=1), empty_state.usage)
