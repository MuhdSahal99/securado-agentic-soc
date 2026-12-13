"""Harness execution state: what a checkpoint holds for one run.

Execution state only (spec rule 2): steps taken, tool outcomes, evidence ids
and budget usage. Case truth stays in RiskPulse. Tool summaries are untrusted
data and are stored truncated.
"""

from enum import StrEnum

from pydantic import Field, JsonValue

from securado.contracts.base import ApprovalId, Contract, EvidenceId, RunId, TaskId, UtcDatetime
from securado.gateways.llm.client import ToolUse
from securado.harness.budgets import BudgetUsage
from securado.harness.policy import Decision

MAX_TOOL_SUMMARY = 4000


class ToolStatus(StrEnum):
    SUCCESS = "success"
    ERROR = "error"
    DENIED = "denied"
    APPROVAL_REQUIRED = "approval_required"
    SKIPPED_BUDGET = "skipped_budget"


class ToolRecord(Contract):
    tool_use_id: str = Field(min_length=1, max_length=100)
    tool_name: str
    args_hash: str
    decision: Decision
    rule_id: str
    status: ToolStatus
    summary: str = Field(default="", max_length=MAX_TOOL_SUMMARY)
    evidence_ids: tuple[EvidenceId, ...] = ()
    error_code: str | None = None
    retryable: bool = False
    approval_id: ApprovalId | None = None
    guard_flags: tuple[str, ...] = ()
    """Guardrail kinds found in the tool output (signals only; it stays data)."""


class StepRecord(Contract):
    index: int = Field(ge=0)
    text: str = ""
    tool_uses: tuple[ToolUse, ...] = ()
    tool_results: tuple[ToolRecord, ...] = ()
    input_tokens: int = Field(default=0, ge=0)
    output_tokens: int = Field(default=0, ge=0)
    output_errors: tuple[str, ...] = ()
    """Why a final answer was rejected by verification (empty if none)."""


class HarnessState(Contract):
    run_id: RunId
    tenant_id: str
    task_id: TaskId
    started_at: UtcDatetime
    steps: tuple[StepRecord, ...] = ()
    usage: BudgetUsage = Field(default_factory=BudgetUsage)
    final_answer: str | None = None
    final_output: JsonValue = None
    """The verified JSON output of a delegated task (harness/verification.py)."""
    parked_at: UtcDatetime | None = None
    """Set when the run parks for approval; cleared on resume."""
    waited_seconds: float = Field(default=0.0, ge=0)
    """Time spent parked for approvals. Not charged to the wall-time budget."""

    @property
    def evidence_ids(self) -> tuple[str, ...]:
        seen: dict[str, None] = {}
        for step in self.steps:
            for record in step.tool_results:
                seen.update(dict.fromkeys(record.evidence_ids))
        return tuple(seen)

    def with_step(self, step: StepRecord, usage: BudgetUsage) -> "HarnessState":
        if step.index != len(self.steps):
            raise ValueError(f"step {step.index} out of order; expected {len(self.steps)}")
        return self.model_copy(update={"steps": (*self.steps, step), "usage": usage})
