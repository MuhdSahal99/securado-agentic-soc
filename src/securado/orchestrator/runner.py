"""The orchestrator: drives one workflow run on our DurableExecutor (spec section 7).

An orchestrator run is a normal run with role ``orchestrator``; its task names
the workflow and carries the incident. A worker leases it and calls ``drive``,
which plays rounds: each round replays the LangGraph graph from the start
(graph.py) with memoised node results, then

- finishes the run when an end node is reached or the workflow halts
  (delegation, cost or loop limits), with a reconciled verdict proposal;
- parks it in WAITING_CHILDREN while child runs are pending (a child that
  ends requeues it);
- parks it in WAITING_APPROVAL while only a workflow review is pending (the
  ApprovalService requeues it once decided).

The orchestrator never calls tools; children run in the harness. Our executor
is the only retry owner (ADR-0005, ADR-0022): LangGraph has no checkpointer
and no retry policy, and a retryable error is left to the lease expiry.
"""

from collections.abc import Mapping
from dataclasses import dataclass, field

from pydantic import Field, JsonValue

from securado.audit.writer import AuditSink
from securado.common.clock import Clock
from securado.common.errors import (
    ConfigurationError,
    FencingTokenRejectedError,
    SecuradoError,
    ValidationFailedError,
)
from securado.common.ids import IdFactory
from securado.common.tenancy import ActorKind, TenantContext
from securado.contracts.base import Contract
from securado.contracts.incident import Incident
from securado.contracts.run import RunState
from securado.contracts.task import Budget, Role, Task
from securado.executor.interface import DurableExecutor, Lease, RunRecord, RunUsage
from securado.harness.tracing import AttrValue, RunTracer, SpanName
from securado.orchestrator.actions import ActionDeps, RoundActions
from securado.orchestrator.delegation import ChildStatus
from securado.orchestrator.functions import STEP_FUNCTIONS, StepFunction
from securado.orchestrator.graph import PassResult, run_pass
from securado.orchestrator.reconcile import reconcile
from securado.orchestrator.state import (
    CASE_KEY,
    HYPOTHESES_KEY,
    INCIDENT_KEY,
    INITIAL_KEYS,
    WORKFLOW_KEY,
    OrchestrationResult,
    OrchestratorState,
)
from securado.orchestrator.workflow import Outcome, Workflow, WorkflowCatalog

MAX_ROUNDS_PER_LEASE = 10
ORCHESTRATOR_BUDGET = Budget(max_steps=100, max_tool_calls=0, max_retries=3)
"""The orchestrator's own run: no tools; its steps count rounds."""


@dataclass(frozen=True)
class OrchestratorDeps:
    executor: DurableExecutor
    actions: ActionDeps
    catalog: WorkflowCatalog
    audit: AuditSink
    tracer: RunTracer
    clock: Clock
    functions: Mapping[str, StepFunction] = field(default_factory=lambda: STEP_FUNCTIONS)


class OrchestratorOutcome(Contract):
    run_id: str
    state: RunState
    reason: str
    rounds: int = Field(ge=0)


def orchestration_task(
    ctx: TenantContext,
    ids: IdFactory,
    clock: Clock,
    *,
    incident: Incident,
    workflow: Workflow,
    idempotency_key: str,
    case: dict[str, JsonValue] | None = None,
    hypotheses: list[JsonValue] | None = None,
) -> Task:
    """The task for an orchestrator run of ``workflow`` over ``incident``.

    ``case`` is the RiskPulse case reference; ``hypotheses`` are the Hypothesis
    Engine's starting proposals. Both are optional and become workflow state.
    """
    ctx.require_tenant(incident.tenant_id)
    inputs: dict[str, JsonValue] = {
        WORKFLOW_KEY: workflow.name,
        INCIDENT_KEY: incident.model_dump(mode="json"),
    }
    if case is not None:
        inputs[CASE_KEY] = case
    if hypotheses is not None:
        inputs[HYPOTHESES_KEY] = hypotheses
    return Task.new(
        ctx,
        ids,
        clock,
        objective=f"Run workflow {workflow.name} {workflow.version} for incident {incident.id}",
        role=Role.ORCHESTRATOR,
        inputs=inputs,
        budget=ORCHESTRATOR_BUDGET,
        incident_id=incident.id,
        idempotency_key=idempotency_key,
    )


def is_orchestration(task: Task) -> bool:
    return task.role is Role.ORCHESTRATOR


class Orchestrator:
    def __init__(self, deps: OrchestratorDeps) -> None:
        self._d = deps

    async def drive(self, lease: Lease) -> OrchestratorOutcome:
        ctx = TenantContext(
            tenant_id=lease.tenant_id,
            actor_id=f"orchestrator:{lease.worker_id}",
            actor_kind=ActorKind.SYSTEM,
        )
        parent = self._d.executor.get(ctx, lease.run_id)
        attrs: dict[str, AttrValue] = {
            "securado.role": Role.ORCHESTRATOR.value,
            "securado.attempt": lease.attempt,
        }
        with self._d.tracer.span(
            SpanName.RUN, tenant_id=ctx.tenant_id, run_id=lease.run_id, attributes=attrs
        ):
            try:
                workflow = self._workflow(parent.task)
                state = self._restore(ctx, parent, workflow)
                return await self._rounds(ctx, lease, parent, workflow, state)
            except FencingTokenRejectedError:
                run = self._d.executor.get(ctx, lease.run_id).run
                if run.state is RunState.CANCELLED:
                    self._cancel_children(ctx, lease.run_id, "orchestrator run cancelled")
                return OrchestratorOutcome(
                    run_id=run.id, state=run.state, reason="lost authority", rounds=0
                )
            except SecuradoError as exc:
                if exc.retryable:
                    raise
                return self._fail(ctx, lease, f"error: {exc.code}")

    def _workflow(self, task: Task) -> Workflow:
        name = task.inputs.get(WORKFLOW_KEY)
        if not is_orchestration(task) or not isinstance(name, str):
            raise ConfigurationError("not an orchestrator task")
        if not isinstance(task.inputs.get(INCIDENT_KEY), dict):
            raise ValidationFailedError("orchestrator task has no incident")
        return self._d.catalog.get(name)

    def _restore(
        self, ctx: TenantContext, parent: RunRecord, workflow: Workflow
    ) -> OrchestratorState:
        checkpoint = self._d.executor.latest_checkpoint(ctx, parent.run.id)
        if checkpoint is None:
            return OrchestratorState(
                run_id=parent.run.id,
                tenant_id=ctx.tenant_id,
                workflow=workflow.name,
                workflow_version=workflow.version,
            )
        state = OrchestratorState.model_validate(checkpoint.payload)
        if (state.workflow, state.workflow_version) != (workflow.name, workflow.version):
            raise ConfigurationError("workflow changed while the run was in flight")
        return state

    async def _rounds(
        self,
        ctx: TenantContext,
        lease: Lease,
        parent: RunRecord,
        workflow: Workflow,
        state: OrchestratorState,
    ) -> OrchestratorOutcome:
        for _ in range(MAX_ROUNDS_PER_LEASE):
            actions = RoundActions(self._d.actions, ctx, parent, workflow, state)
            with self._d.tracer.span(
                SpanName.ORCHESTRATOR_ROUND,
                tenant_id=ctx.tenant_id,
                run_id=lease.run_id,
                attributes={"securado.workflow": workflow.name, "securado.round": state.passes},
            ):
                inputs = parent.task.inputs
                initial = {k: inputs[k] for k in INITIAL_KEYS if k in inputs}
                result = await run_pass(workflow, self._d.functions, actions, initial)
            state = _advance(state, actions, result)
            if result.outcomes or result.halts:
                return self._complete(ctx, lease, workflow, state, result)
            self._save(lease, state)
            pending = state.pending_children()
            if pending:
                reason = f"waiting for {len(pending)} child run(s)"
                run = self._d.executor.wait_for_children(lease, pending, reason)
                if run.state is RunState.WAITING_CHILDREN:
                    return self._outcome(run.id, run.state, reason, state)
                continue  # a child ended meanwhile: play another round now
            if actions.waiting_approvals:
                reason = "waiting for a workflow review"
                run = self._d.executor.finish(lease, RunState.WAITING_APPROVAL, reason)
                return self._outcome(run.id, run.state, reason, state)
            return self._fail(ctx, lease, "workflow stopped before an end node")
        return self._fail(ctx, lease, f"no end after {MAX_ROUNDS_PER_LEASE} rounds")

    def _complete(
        self,
        ctx: TenantContext,
        lease: Lease,
        workflow: Workflow,
        state: OrchestratorState,
        result: PassResult,
    ) -> OrchestratorOutcome:
        verdict = reconcile(workflow, result.data)
        if result.halts:
            outcome, reason = Outcome.ESCALATE, "; ".join(result.halts)[:500]
        else:
            outcome, reason = result.outcomes[0], f"reached {result.path[-1]}"
        failed = [r for r in state.results.values() if r.status is ChildStatus.FAILED]
        if failed:
            # A failed child (say the case note was never written) needs a person,
            # even when the verdict itself stands (rule 7).
            extra = tuple(
                {"child_failed": r.node_id, "run_id": r.run_id, "reason": r.reason or ""}
                for r in failed
            )
            verdict = verdict.model_copy(update={"issues": (*verdict.issues, *extra)})
        if outcome is Outcome.ESCALATE or failed:
            verdict = verdict.model_copy(update={"escalate": True})
        final = state.model_copy(
            update={
                "result": OrchestrationResult(
                    outcome=outcome, verdict=verdict, reason=reason, finished_at=self._d.clock.now()
                )
            }
        )
        self._save(lease, final)
        self._cancel_children(ctx, lease.run_id, f"workflow ended: {outcome.value}")
        run = self._d.executor.finish(lease, RunState.SUCCEEDED, f"{outcome.value}: {reason}"[:500])
        self._d.audit.append(
            ctx,
            action="orchestrator.completed",
            run_id=run.id,
            payload={
                "workflow": workflow.name,
                "version": workflow.version,
                "outcome": outcome.value,
                "verdict": verdict.verdict,
                "agreement": verdict.agreement.value,
                "escalate": verdict.escalate,
                "reason": reason,
                "failed_children": [r.run_id for r in failed],
            },
        )
        return self._outcome(run.id, run.state, reason, final)

    def _fail(self, ctx: TenantContext, lease: Lease, reason: str) -> OrchestratorOutcome:
        self._cancel_children(ctx, lease.run_id, f"orchestrator failed: {reason}")
        run = self._d.executor.finish(lease, RunState.FAILED, reason)
        self._d.audit.append(
            ctx, action="orchestrator.failed", run_id=run.id, payload={"reason": reason}
        )
        return OrchestratorOutcome(run_id=run.id, state=run.state, reason=reason, rounds=0)

    def _save(self, lease: Lease, state: OrchestratorState) -> None:
        usage = RunUsage(steps=state.passes, tokens=state.llm_tokens(), cost_usd=state.cost_usd())
        self._d.executor.save_checkpoint(lease, state.model_dump(mode="json"), usage)

    def _cancel_children(self, ctx: TenantContext, run_id: str, reason: str) -> None:
        checkpoint = self._d.executor.latest_checkpoint(ctx, run_id)
        if checkpoint is None:
            return
        state = OrchestratorState.model_validate(checkpoint.payload)
        self._d.actions.delegator.cancel(ctx, list(state.children.values()), reason)

    @staticmethod
    def _outcome(
        run_id: str, run_state: RunState, reason: str, state: OrchestratorState
    ) -> OrchestratorOutcome:
        return OrchestratorOutcome(
            run_id=run_id, state=run_state, reason=reason, rounds=state.passes
        )


def _advance(
    state: OrchestratorState, actions: RoundActions, result: PassResult
) -> OrchestratorState:
    return state.model_copy(
        update={
            "passes": state.passes + 1,
            "children": actions.children,
            "results": actions.results,
            "approvals": actions.approvals,
            "llm": actions.llm_results,
            "data": result.data,
            "path": result.path,
        }
    )
