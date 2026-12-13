"""Stop conditions, checked after every step and before every model call.

Order: cancelled, final answer, budget, repeated tool call (loop), no new
evidence (stall). Loops and stalls escalate to a human instead of retrying.
"""

from collections import Counter
from enum import StrEnum

from pydantic import Field

from securado.contracts.base import Contract
from securado.contracts.run import RunState
from securado.contracts.task import Budget
from securado.harness.budgets import BudgetKind, exhausted
from securado.harness.state import HarnessState


class StopReason(StrEnum):
    FINAL_ANSWER = "final_answer"
    CANCELLED = "cancelled"
    BUDGET = "budget"
    LOOP_DETECTED = "loop_detected"
    STALLED = "stalled"
    INVALID_OUTPUT = "invalid_output"
    ERROR = "error"


class StallConfig(Contract):
    max_identical_calls: int = Field(default=3, ge=2)
    """The same tool with the same args this many times in a run is a loop."""
    max_rejected_answers: int = Field(default=2, ge=1)
    """Final answers rejected by verification before the run fails."""
    no_new_evidence_steps: int = Field(default=5, ge=1)
    """This many tool-using steps in a row with no new evidence is a stall."""


class Termination(Contract):
    reason: StopReason
    run_state: RunState
    detail: str = Field(max_length=500)
    budget_kind: BudgetKind | None = None
    escalate: bool = False


def _repeated_call(state: HarnessState, limit: int) -> str | None:
    counts = Counter(
        (record.tool_name, record.args_hash) for step in state.steps for record in step.tool_results
    )
    hit = next(((name, n) for (name, _h), n in counts.items() if n >= limit), None)
    return None if hit is None else f"{hit[0]} called {hit[1]} times with the same arguments"


def _stalled(state: HarnessState, window: int) -> bool:
    tool_steps = [s for s in state.steps if s.tool_results]
    if len(tool_steps) < window:
        return False
    before = {e for s in tool_steps[:-window] for r in s.tool_results for e in r.evidence_ids}
    recent = {e for s in tool_steps[-window:] for r in s.tool_results for e in r.evidence_ids}
    return not (recent - before)


def _misbehaviour(state: HarnessState, config: StallConfig) -> Termination | None:
    """Rejected answers, loops and stalls: stop and escalate to a human."""
    rejected = sum(1 for step in state.steps if step.output_errors)
    if rejected >= config.max_rejected_answers:
        detail = f"final answer rejected {rejected} times: {state.steps[-1].output_errors[0]}"
        return Termination(
            reason=StopReason.INVALID_OUTPUT,
            run_state=RunState.FAILED,
            detail=detail,
            escalate=True,
        )
    loop = _repeated_call(state, config.max_identical_calls)
    if loop is not None:
        return Termination(
            reason=StopReason.LOOP_DETECTED, run_state=RunState.FAILED, detail=loop, escalate=True
        )
    if _stalled(state, config.no_new_evidence_steps):
        detail = f"no new evidence in {config.no_new_evidence_steps} tool steps"
        return Termination(
            reason=StopReason.STALLED, run_state=RunState.FAILED, detail=detail, escalate=True
        )
    return None


def check(
    state: HarnessState,
    budget: Budget,
    elapsed_seconds: float,
    *,
    cancelled: bool = False,
    stall: StallConfig | None = None,
) -> Termination | None:
    config = stall or StallConfig()
    if cancelled:
        return Termination(
            reason=StopReason.CANCELLED, run_state=RunState.CANCELLED, detail="cancelled"
        )
    if state.final_answer is not None:
        return Termination(
            reason=StopReason.FINAL_ANSWER, run_state=RunState.SUCCEEDED, detail="final answer"
        )
    kind = exhausted(budget, state.usage, elapsed_seconds)
    if kind is not None:
        return Termination(
            reason=StopReason.BUDGET,
            run_state=RunState.FAILED,
            detail=f"budget exceeded: {kind}",
            budget_kind=kind,
            escalate=True,
        )
    return _misbehaviour(state, config)
