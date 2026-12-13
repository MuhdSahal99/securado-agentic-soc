"""Incident intake: from an alert on a RiskPulse case to an orchestrator run.

RiskPulse owns the case (rule 2), so intake only reads it to check it exists
in the caller's tenant; it never creates or changes it. The incident text is
untrusted data. Intake picks the workflow, asks the Hypothesis Engine for
starting hypotheses and submits one orchestrator run per tenant and dedupe
key: a repeated alert returns the run that already exists.
"""

from dataclasses import dataclass

from pydantic import Field, JsonValue

from securado.audit.writer import AuditSink
from securado.common.clock import Clock
from securado.common.errors import NotFoundError, PolicyDeniedError, RateLimitedError
from securado.common.ids import IdFactory
from securado.common.tenancy import TenantContext
from securado.contracts.base import Contract, ExternalRef, UtcDatetime
from securado.contracts.incident import MAX_RAW_ASSERTION, Entity, Incident, Severity
from securado.contracts.run import RunState
from securado.contracts.task import Role
from securado.executor.interface import Checkpoint, DurableExecutor, RunRecord
from securado.gateways.agentic.service import SCOPE_READ, AgenticQuotas
from securado.harness import guardrails
from securado.hypotheses.engine import HypothesisEngine
from securado.orchestrator.delegation import ChildStatus
from securado.orchestrator.reconcile import CaseVerdict
from securado.orchestrator.runner import orchestration_task
from securado.orchestrator.state import HYPOTHESES_KEY, WORKFLOW_KEY, OrchestratorState
from securado.orchestrator.workflow import Outcome, WorkflowCatalog
from securado.riskpulse_client.interface import RiskPulseClient

SCOPE_INTAKE = "incidents:create"
MAX_ENTITIES = 200


class IncidentIntake(Contract):
    """An alert as RiskPulse sends it, with the case it belongs to."""

    riskpulse_case_id: ExternalRef
    source: str = Field(min_length=1, max_length=200)
    raw_assertion: str = Field(min_length=1, max_length=MAX_RAW_ASSERTION)
    severity: Severity
    entities: tuple[Entity, ...] = Field(default=(), max_length=MAX_ENTITIES)
    dedupe_key: str = Field(min_length=1, max_length=512)
    occurred_at: UtcDatetime | None = None


class IntakeView(Contract):
    incident_id: str
    run_id: str
    workflow: str
    state: RunState
    hypotheses: int = Field(ge=0)
    created: bool
    guard_flags: tuple[str, ...] = ()
    """Guardrail kinds found in the alert text: a signal for the analyst; it stays data."""


class ChildView(Contract):
    node: str
    visit: int
    run_id: str
    status: ChildStatus


class OrchestrationView(Contract):
    run_id: str
    incident_id: str | None
    workflow: str
    state: RunState
    state_reason: str | None
    rounds: int
    cost_usd: str
    children: tuple[ChildView, ...] = ()
    approval_ids: tuple[str, ...] = ()
    outcome: Outcome | None = None
    verdict: CaseVerdict | None = None
    """A PROPOSAL for the analyst and RiskPulse, never case truth."""


@dataclass(frozen=True)
class IntakeDeps:
    executor: DurableExecutor
    catalog: WorkflowCatalog
    riskpulse: RiskPulseClient
    hypotheses: HypothesisEngine
    audit: AuditSink
    ids: IdFactory
    clock: Clock
    quotas: AgenticQuotas


def _require(ctx: TenantContext, scope: str) -> None:
    if not ctx.has_scope(scope):
        raise PolicyDeniedError(f"missing scope {scope}", details={"scope": scope})


def alert_text(body: IncidentIntake) -> str:
    """Every attacker-reachable string of an alert, for the guardrail scan."""
    return "\n".join([body.raw_assertion, *(e.value for e in body.entities)])


def dedupe_idempotency_key(dedupe_key: str) -> str:
    """Executor idempotency keys are per tenant, so the dedupe key is enough."""
    return f"incident:{dedupe_key}"


class IntakeService:
    def __init__(self, deps: IntakeDeps) -> None:
        self._d = deps

    async def receive(self, ctx: TenantContext, body: IncidentIntake) -> IntakeView:
        _require(ctx, SCOPE_INTAKE)
        case = await self._d.riskpulse.get_case(ctx, body.riskpulse_case_id)
        incident = Incident.new(
            ctx, self._d.ids, self._d.clock, **body.model_dump(exclude={"riskpulse_case_id"})
        )
        workflow = self._d.catalog.select(incident)
        if self._d.executor.count_active(ctx) >= self._d.quotas.max_active_runs:
            raise RateLimitedError("active run quota reached")
        hypotheses = self._d.hypotheses.propose(ctx, incident)
        seeds: list[JsonValue] = [
            {"id": h.id, "statement": h.statement, "confidence": h.confidence} for h in hypotheses
        ]
        task = orchestration_task(
            ctx,
            self._d.ids,
            self._d.clock,
            incident=incident,
            workflow=workflow,
            idempotency_key=dedupe_idempotency_key(body.dedupe_key),
            case={
                "riskpulse_case_id": case.riskpulse_case_id,
                "title": case.title,
                "severity": case.severity.value,
            },
            hypotheses=seeds,
        )
        run = self._d.executor.submit(ctx, task)
        created = run.task_id == task.id
        record = self._d.executor.get(ctx, run.id)
        flags = guardrails.kinds(guardrails.scan(alert_text(body)))
        if created and flags:
            self._d.audit.append(
                ctx,
                action="guardrail.flagged",
                run_id=run.id,
                payload={"source": "incident", "incident_id": incident.id, "kinds": list(flags)},
            )
        if created:
            self._d.audit.append(
                ctx,
                action="incident.received",
                run_id=run.id,
                payload={
                    "incident_id": incident.id,
                    "source": incident.source,
                    "workflow": workflow.name,
                    "version": workflow.version,
                    "hypotheses": len(seeds),
                },
            )
        inputs = record.task.inputs
        stored = inputs.get(HYPOTHESES_KEY)
        return IntakeView(
            incident_id=str(record.task.incident_id),
            run_id=run.id,
            workflow=str(inputs.get(WORKFLOW_KEY)),
            state=record.run.state,
            hypotheses=len(stored) if isinstance(stored, list) else 0,
            created=created,
            guard_flags=tuple(flags),
        )

    def orchestration(self, ctx: TenantContext, run_id: str) -> OrchestrationView:
        """Progress and, once finished, the proposed verdict of an orchestrator run."""
        _require(ctx, SCOPE_READ)
        record = self._d.executor.get(ctx, run_id)
        if record.task.role is not Role.ORCHESTRATOR:
            raise NotFoundError(f"no orchestration {run_id}")
        return orchestration_view(record, self._d.executor.latest_checkpoint(ctx, run_id))


def orchestration_view(record: RunRecord, checkpoint: Checkpoint | None) -> OrchestrationView:
    run = record.run
    state = None
    if checkpoint is not None:
        state = OrchestratorState.model_validate(checkpoint.payload)
    children: list[ChildView] = []
    if state is not None:
        for key, child_id in state.children.items():
            node, _, visit = key.rpartition(":")
            known = state.results.get(key)
            status = known.status if known is not None else ChildStatus.PENDING
            children.append(ChildView(node=node, visit=int(visit), run_id=child_id, status=status))
    result = state.result if state is not None else None
    return OrchestrationView(
        run_id=run.id,
        incident_id=record.task.incident_id,
        workflow=str(record.task.inputs.get(WORKFLOW_KEY)),
        state=run.state,
        state_reason=run.state_reason,
        rounds=state.passes if state is not None else 0,
        cost_usd=str(run.cost_usd),
        children=tuple(children),
        approval_ids=tuple(state.approvals.values()) if state is not None else (),
        outcome=result.outcome if result is not None else None,
        verdict=result.verdict if result is not None else None,
    )
