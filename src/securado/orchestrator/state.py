"""Orchestrator execution state: what a checkpoint holds for an orchestrator run.

Execution state only (rule 2): which child runs were started per node and
visit, their last known results, the approvals opened, the model outputs of
``llm`` nodes and the final proposed verdict. The case itself stays in
RiskPulse. Our DurableExecutor stores this; LangGraph keeps nothing between
passes (ADR-0022).
"""

from decimal import Decimal

from pydantic import Field, JsonValue

from securado.contracts.base import ApprovalId, Contract, RunId, UtcDatetime
from securado.orchestrator.delegation import ChildResult, ChildStatus
from securado.orchestrator.reconcile import CaseVerdict
from securado.orchestrator.workflow import Outcome

WORKFLOW_KEY = "workflow"
INCIDENT_KEY = "incident"
CASE_KEY = "case"
HYPOTHESES_KEY = "hypotheses"
INITIAL_KEYS = (INCIDENT_KEY, CASE_KEY, HYPOTHESES_KEY)
"""Task inputs copied into the workflow state before the first node."""


def visit_key(node_id: str, visit: int) -> str:
    return f"{node_id}:{visit}"


class LlmResult(Contract):
    output: JsonValue = None
    """Verified JSON output, or None when the answer was rejected."""
    reason: str | None = None
    tokens: int = Field(default=0, ge=0)
    cost_usd: Decimal = Field(default=Decimal(0), ge=0)


class OrchestrationResult(Contract):
    outcome: Outcome
    verdict: CaseVerdict
    reason: str = Field(default="", max_length=500)
    finished_at: UtcDatetime


class OrchestratorState(Contract):
    run_id: RunId
    tenant_id: str
    workflow: str
    workflow_version: str
    passes: int = Field(default=0, ge=0)
    children: dict[str, RunId] = Field(default_factory=dict)
    """``node:visit`` -> child run id, so a replayed pass never delegates twice."""
    results: dict[str, ChildResult] = Field(default_factory=dict)
    approvals: dict[str, ApprovalId] = Field(default_factory=dict)
    llm: dict[str, LlmResult] = Field(default_factory=dict)
    data: dict[str, JsonValue] = Field(default_factory=dict)
    """Workflow state from the last pass: node id -> output (for reading, not replay)."""
    path: tuple[str, ...] = ()
    """Nodes completed in the last pass, in order."""
    result: OrchestrationResult | None = None

    def cost_usd(self) -> Decimal:
        child_cost = sum((r.cost_usd for r in self.results.values()), Decimal(0))
        return child_cost + sum((r.cost_usd for r in self.llm.values()), Decimal(0))

    def llm_tokens(self) -> int:
        return sum(r.tokens for r in self.llm.values())

    def pending_children(self) -> list[RunId]:
        return [r.run_id for r in self.results.values() if r.status is ChildStatus.PENDING]
