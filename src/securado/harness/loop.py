"""The agent loop (spec section 6): one explicit, testable loop per run.

Per step: assemble context, call the LLM Gateway, then for every proposed
tool use ask the policy engine; only ALLOWed calls reach the Tool Gateway,
with the lease's fencing token. Checkpoint after every step. A call that
needs approval ends the step and parks the run in WAITING_APPROVAL, so no
worker or model is held. Stop conditions come from ``termination``.

Errors: a retryable error propagates and the lease is left to expire, so the
executor (the only retry owner) retries from the last checkpoint. A terminal
error fails the run with its error code. A lost fencing token ends the worker
without writing anything.
"""

import contextlib
from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import StrEnum

from pydantic import JsonValue

from securado.audit.writer import AuditSink
from securado.common.canonical import canonical_json, sha256_hex
from securado.common.clock import Clock
from securado.common.errors import (
    ActionIncompleteError,
    BudgetExceededError,
    ConfigurationError,
    FencingTokenRejectedError,
    SecuradoError,
)
from securado.common.ids import IdFactory
from securado.common.tenancy import ActorKind, TenantContext
from securado.contracts.approval import ApprovalStatus
from securado.contracts.base import Contract
from securado.contracts.run import InvalidTransitionError, RunState
from securado.contracts.task import Role, Task
from securado.contracts.tool_call import RiskClass, ToolCall, ToolOutcome
from securado.executor.interface import DurableExecutor, Lease, RunUsage
from securado.gateways.llm.client import StopReason as LLMStop
from securado.gateways.llm.client import ToolUse
from securado.gateways.llm.gateway import LLMGateway
from securado.gateways.tool.interface import ToolDescriptor, ToolGateway
from securado.harness import guardrails, termination
from securado.harness.approvals import ApprovalService, ProposedAction
from securado.harness.budgets import (
    BudgetKind,
    BudgetUsage,
    PriceTable,
    TenantLedger,
    tool_call_allowed,
)
from securado.harness.context import RoleProfile, assemble
from securado.harness.policy import Decision, PolicyDecision, PolicyEngine, PolicyInput
from securado.harness.state import (
    MAX_TOOL_SUMMARY,
    HarnessState,
    StepRecord,
    ToolRecord,
    ToolStatus,
)
from securado.harness.tracing import RunTracer, SpanName, set_attributes, set_llm_usage
from securado.harness.verification import requires_structured_output, verify_output

TOOL_NOT_AVAILABLE = "harness.tool_not_available"
RISK_CEILING = "harness.role_risk_ceiling"
SECRET_IN_ARGS = "guardrail.secret_in_args"  # noqa: S105 - a rule id, not a secret
FLAGGED_RATIONALE = (
    "[Guardrail: this rationale contains text that looks like instructions from data] "
)
MAX_APPROVAL_TEXT = 2000
MCP_DRIVER_KEY = "driver"
MCP_DRIVER = "mcp"
_RISK_ORDER = {r: i for i, r in enumerate(RiskClass)}


def _verify(
    final: str, profile: RoleProfile, task: Task, state: HarnessState
) -> tuple[JsonValue, tuple[str, ...]]:
    """Check a delegated task's final answer against its role's output schema."""
    if profile.output_schema is None or not requires_structured_output(profile, task):
        return None, ()
    succeeded = {
        r.tool_name for s in state.steps for r in s.tool_results if r.status is ToolStatus.SUCCESS
    }
    output, errors = verify_output(
        final, profile.output_schema, state.evidence_ids, profile.claims, succeeded
    )
    return output, tuple(errors)


class StepSignal(StrEnum):
    CONTINUE = "continue"
    APPROVAL = "approval"
    TOOL_BUDGET = "tool_budget"


@dataclass(frozen=True)
class HarnessDeps:
    executor: DurableExecutor
    llm: LLMGateway
    tools: ToolGateway
    policy: PolicyEngine
    audit: AuditSink
    tracer: RunTracer
    clock: Clock
    ids: IdFactory
    prices: PriceTable
    ledger: TenantLedger
    profiles: Mapping[Role, RoleProfile]
    approvals: ApprovalService
    stall: termination.StallConfig = field(default_factory=termination.StallConfig)


class LoopOutcome(Contract):
    run_id: str
    state: RunState
    reason: str
    steps: int


class AgentHarness:
    def __init__(self, deps: HarnessDeps) -> None:
        self._d = deps

    async def run_once(self, worker_id: str) -> LoopOutcome | None:
        lease = self._d.executor.acquire(worker_id)
        return None if lease is None else await self.drive(lease)

    async def drive(self, lease: Lease) -> LoopOutcome:
        ctx = TenantContext(
            tenant_id=lease.tenant_id,
            actor_id=f"agent:{lease.worker_id}",
            actor_kind=ActorKind.AGENT,
        )
        task = self._d.executor.get(ctx, lease.run_id).task
        profile = self._d.profiles.get(task.role)
        if profile is not None:
            ctx = ctx.model_copy(update={"scopes": profile.scopes})
        state = self._restore(ctx, lease, task)
        attrs = {"securado.role": task.role.value, "securado.attempt": lease.attempt}
        with self._d.tracer.span(
            SpanName.RUN, tenant_id=ctx.tenant_id, run_id=lease.run_id, attributes=attrs
        ):
            if task.inputs.get(MCP_DRIVER_KEY) == MCP_DRIVER:
                # An MCP session's run: only that session may drive it (ADR-0016).
                return self._finish(ctx, lease, state, RunState.FAILED, "mcp session lost")
            try:
                state = await self._apply_decisions(ctx, lease, state)
                return await self._loop(ctx, lease, task, state)
            except FencingTokenRejectedError:
                run = self._d.executor.get(ctx, lease.run_id).run
                return LoopOutcome(
                    run_id=run.id, state=run.state, reason="lost authority", steps=run.steps
                )
            except SecuradoError as exc:
                if exc.retryable:
                    self._attempt_failed(ctx, lease, task, exc)
                    raise
                return self._finish(ctx, lease, state, RunState.FAILED, f"error: {exc.code}")

    def _wake_if_decided(self, ctx: TenantContext, state: HarnessState) -> None:
        """Close the race with a fast approver (ADR-0027).

        A decision that lands between opening the request and parking the run finds
        the run still RUNNING, so the approval service leaves it to the sweeper.
        Checking once more after parking wakes the run at once instead.
        """
        ids = [r.approval_id for r in state.steps[-1].tool_results if r.approval_id]
        statuses = [self._d.approvals.status(ctx, i) for i in ids]
        if ids and all(s is not ApprovalStatus.PENDING for s in statuses):
            with contextlib.suppress(InvalidTransitionError):
                self._d.executor.resume_waiting(ctx, state.run_id)

    def _attempt_failed(
        self, ctx: TenantContext, lease: Lease, task: Task, exc: SecuradoError
    ) -> None:
        """Make a retryable failure visible: the executor retries, or fails the run when
        this was the last attempt (rule 7)."""
        attempts = task.budget.max_retries + 1
        self._d.audit.append(
            ctx,
            action="run.attempt_failed",
            payload={
                "code": exc.code,
                "attempt": lease.attempt,
                "max_attempts": attempts,
                "exhausted": lease.attempt >= attempts,
            },
            run_id=lease.run_id,
        )

    def _restore(self, ctx: TenantContext, lease: Lease, task: Task) -> HarnessState:
        checkpoint = self._d.executor.latest_checkpoint(ctx, lease.run_id)
        if checkpoint is None:
            state = HarnessState(
                run_id=lease.run_id,
                tenant_id=ctx.tenant_id,
                task_id=task.id,
                started_at=self._d.clock.now(),
            )
        else:
            state = HarnessState.model_validate(checkpoint.payload)
        usage = state.usage.model_copy(update={"retries": lease.attempt - 1})
        waited = state.waited_seconds
        if state.parked_at is not None:
            waited += max(0.0, (self._d.clock.now() - state.parked_at).total_seconds())
        return state.model_copy(
            update={"usage": usage, "parked_at": None, "waited_seconds": waited}
        )

    async def _loop(
        self, ctx: TenantContext, lease: Lease, task: Task, state: HarnessState
    ) -> LoopOutcome:
        profile = self._d.profiles.get(task.role)
        if profile is None:
            raise ConfigurationError(f"no role profile for {task.role}")
        while True:
            run = self._d.executor.get(ctx, lease.run_id).run
            elapsed = (self._d.clock.now() - state.started_at).total_seconds()
            elapsed -= state.waited_seconds
            stop = termination.check(
                state,
                task.budget,
                elapsed,
                cancelled=run.state is RunState.CANCELLED,
                stall=self._d.stall,
            )
            if stop is None:
                try:
                    self._d.ledger.check(ctx.tenant_id, self._d.clock.now())
                except BudgetExceededError:
                    stop = _budget_stop(BudgetKind.COST, "tenant daily budget exhausted")
            if stop is not None:
                return self._stop(ctx, lease, state, stop)
            state, signal = await self._step(ctx, lease, task, profile, state)
            if signal is StepSignal.APPROVAL:
                parked = self._finish(
                    ctx, lease, state, RunState.WAITING_APPROVAL, "approval required"
                )
                self._wake_if_decided(ctx, state)
                return parked
            if signal is StepSignal.TOOL_BUDGET:
                stop = _budget_stop(BudgetKind.TOOL_CALLS, "budget exceeded: tool_calls")
                return self._stop(ctx, lease, state, stop)
            lease = self._d.executor.heartbeat(lease)

    async def _step(
        self,
        ctx: TenantContext,
        lease: Lease,
        task: Task,
        profile: RoleProfile,
        state: HarnessState,
    ) -> tuple[HarnessState, StepSignal]:
        index = len(state.steps)
        with self._d.tracer.span(
            SpanName.STEP, tenant_id=ctx.tenant_id, run_id=lease.run_id, attributes={"step": index}
        ):
            request = assemble(ctx, state, task, profile, tools=self._d.tools.specs(ctx))
            with self._d.tracer.span(
                SpanName.LLM_CALL, tenant_id=ctx.tenant_id, run_id=lease.run_id
            ) as span:
                response = await self._d.llm.complete(ctx, request)
                usage = response.usage
                cost = self._d.prices.cost(response.model, usage.input_tokens, usage.output_tokens)
                set_llm_usage(
                    span,
                    model=response.model,
                    input_tokens=usage.input_tokens,
                    output_tokens=usage.output_tokens,
                    cost_usd=cost,
                )
            tokens = usage.input_tokens + usage.output_tokens
            totals = state.usage.charge(steps=1, tokens=tokens, cost_usd=cost)
            self._d.ledger.charge(ctx.tenant_id, self._d.clock.now(), tokens=tokens, cost_usd=cost)
            records: list[ToolRecord] = []
            for use in response.tool_uses:
                record, totals = await self._tool(
                    ctx,
                    lease,
                    use,
                    task=task,
                    profile=profile,
                    index=index,
                    totals=totals,
                    rationale=response.content,
                )
                records.append(record)
            final = response.content.strip()
            is_final = bool(
                not response.tool_uses and response.stop_reason is LLMStop.END_TURN and final
            )
            output, errors = _verify(final, profile, task, state) if is_final else (None, ())
            step = StepRecord(
                index=index,
                text=response.content,
                tool_uses=response.tool_uses,
                tool_results=tuple(records),
                input_tokens=usage.input_tokens,
                output_tokens=usage.output_tokens,
                output_errors=errors,
            )
            state = state.with_step(step, totals)
            if is_final and not errors:
                state = state.model_copy(update={"final_answer": final, "final_output": output})
            if any(r.status is ToolStatus.APPROVAL_REQUIRED for r in records):
                state = state.model_copy(update={"parked_at": self._d.clock.now()})
            self._checkpoint(ctx, lease, state, step)
        statuses = {r.status for r in records}
        if ToolStatus.APPROVAL_REQUIRED in statuses:
            return state, StepSignal.APPROVAL
        if ToolStatus.SKIPPED_BUDGET in statuses:
            return state, StepSignal.TOOL_BUDGET
        return state, StepSignal.CONTINUE

    async def _tool(
        self,
        ctx: TenantContext,
        lease: Lease,
        use: ToolUse,
        *,
        task: Task,
        profile: RoleProfile,
        index: int,
        totals: BudgetUsage,
        rationale: str,
    ) -> tuple[ToolRecord, BudgetUsage]:
        args_hash = sha256_hex(use.arguments)
        base = {"tool_use_id": use.id, "tool_name": use.name, "args_hash": args_hash}
        descriptor = self._d.tools.describe(ctx, use.name)
        refused = self._refuse(ctx, lease, use, descriptor, profile)
        if refused is not None or descriptor is None:
            return ToolRecord(**base, **(refused or _UNAVAILABLE)), totals
        decision = self._decide(ctx, lease, task, descriptor)
        verdict = {"decision": decision.decision, "rule_id": decision.rule_id}
        if decision.decision is Decision.DENY:
            return ToolRecord(**base, **verdict, status=ToolStatus.DENIED), totals
        if decision.decision is Decision.REQUIRE_APPROVAL:
            approval_id = self._note_approval(
                ctx,
                lease,
                use=use,
                descriptor=descriptor,
                decision=decision,
                rationale=rationale or task.objective,
            )
            record = ToolRecord(
                **base, **verdict, status=ToolStatus.APPROVAL_REQUIRED, approval_id=approval_id
            )
            return record, totals
        if not tool_call_allowed(task.budget, totals):
            return ToolRecord(**base, **verdict, status=ToolStatus.SKIPPED_BUDGET), totals
        key = f"{lease.run_id}:{index}:{use.id}"
        record = await self._invoke(
            ctx,
            lease,
            use=use,
            descriptor=descriptor,
            base=base | verdict,
            idempotency_key=key,
            approval_id=None,
        )
        return record, totals.charge(tool_calls=1)

    def _refuse(
        self,
        ctx: TenantContext,
        lease: Lease,
        use: ToolUse,
        descriptor: ToolDescriptor | None,
        profile: RoleProfile,
    ) -> dict[str, object] | None:
        """Checks before policy: tool available to the role, risk ceiling, secrets in args."""
        if descriptor is None or not profile.allows_tool(use.name):
            return _UNAVAILABLE
        if _RISK_ORDER[descriptor.risk_class] > _RISK_ORDER[profile.risk_ceiling]:
            return _denied(RISK_CEILING)
        if descriptor.risk_class is not RiskClass.READ:
            leaked = guardrails.secret_kinds(use.arguments)
            if leaked:
                self._d.audit.append(
                    ctx,
                    action="guardrail.blocked",
                    payload={
                        "tool": use.name,
                        "args_hash": sha256_hex(use.arguments),
                        "kinds": list(leaked),
                    },
                    run_id=lease.run_id,
                )
                return _denied(SECRET_IN_ARGS)
        return None

    async def _invoke(
        self,
        ctx: TenantContext,
        lease: Lease,
        *,
        use: ToolUse,
        descriptor: ToolDescriptor,
        base: Mapping[str, object],
        idempotency_key: str,
        approval_id: str | None,
    ) -> ToolRecord:
        args_hash = sha256_hex(use.arguments)
        call = ToolCall.new(
            ctx,
            self._d.ids,
            self._d.clock,
            run_id=lease.run_id,
            tool_name=use.name,
            tool_version=descriptor.version,
            args=use.arguments,
            args_hash=args_hash,
            risk_class=descriptor.risk_class,
            idempotency_key=idempotency_key,
            fencing_token=lease.fencing_token,
            approval_id=approval_id,
        )
        with self._d.tracer.span(
            SpanName.TOOL_CALL,
            tenant_id=ctx.tenant_id,
            run_id=lease.run_id,
            attributes={"tool": use.name, "risk_class": descriptor.risk_class.value},
        ) as span:
            invocation = await self._d.tools.invoke(ctx, call)
            set_attributes(span, {"outcome": invocation.result.outcome.value})
        ok = invocation.result.outcome is ToolOutcome.SUCCESS
        flags = guardrails.kinds(guardrails.scan(invocation.summary)) if ok else []
        if flags:
            self._d.audit.append(
                ctx,
                action="guardrail.flagged",
                payload={"call_id": call.id, "tool": use.name, "kinds": list(flags)},
                run_id=lease.run_id,
            )
        self._d.audit.append(
            ctx,
            action="tool.invoked",
            payload={
                "call_id": call.id,
                "tool": use.name,
                "args_hash": args_hash,
                "outcome": invocation.result.outcome.value,
            },
            run_id=lease.run_id,
        )
        return ToolRecord.model_validate(
            dict(base)
            | {
                "status": ToolStatus.SUCCESS if ok else ToolStatus.ERROR,
                "summary": invocation.summary[:MAX_TOOL_SUMMARY],
                "evidence_ids": tuple(e.id for e in invocation.evidence),
                "error_code": invocation.result.error_code,
                "retryable": invocation.result.retryable,
                "approval_id": approval_id,
                "guard_flags": tuple(flags),
            }
        )

    def _decide(
        self, ctx: TenantContext, lease: Lease, task: Task, descriptor: ToolDescriptor
    ) -> PolicyDecision:
        given = PolicyInput(
            tenant_id=ctx.tenant_id,
            role=task.role,
            tool_name=descriptor.spec.name,
            risk_class=descriptor.risk_class,
            at=self._d.clock.now(),
        )
        with self._d.tracer.span(
            SpanName.POLICY_DECISION,
            tenant_id=ctx.tenant_id,
            run_id=lease.run_id,
            attributes={"tool": descriptor.spec.name},
        ) as span:
            decision = self._d.policy.evaluate(given)
            set_attributes(span, {"decision": decision.decision.value, "rule_id": decision.rule_id})
        self._d.audit.append(
            ctx,
            action="policy.decision",
            payload=decision.model_dump(mode="json") | {"tool": descriptor.spec.name},
            run_id=lease.run_id,
        )
        return decision

    def _note_approval(
        self,
        ctx: TenantContext,
        lease: Lease,
        *,
        use: ToolUse,
        descriptor: ToolDescriptor,
        decision: PolicyDecision,
        rationale: str,
    ) -> str:
        """Persist the action and its approval request; the run then parks."""
        group = decision.approver_group or ""
        args_hash = sha256_hex(use.arguments)
        proposed = ProposedAction(
            run_id=lease.run_id,
            tool_name=use.name,
            args_hash=args_hash,
            risk_class=descriptor.risk_class,
            idempotency_key=f"{lease.run_id}:{use.name}:{args_hash}",
            summary=f"{use.name} {canonical_json(use.arguments)}"[:MAX_APPROVAL_TEXT],
            rationale=_approval_rationale(rationale),
        )
        with self._d.tracer.span(
            SpanName.APPROVAL_WAIT,
            tenant_id=ctx.tenant_id,
            run_id=lease.run_id,
            attributes={"tool": use.name, "approver_group": group},
        ):
            _, request = self._d.approvals.open(
                ctx, proposed, group=group, required=decision.required_approvals
            )
            self._d.audit.append(
                ctx,
                action="approval.required",
                payload={"tool": use.name, "tool_use_id": use.id, "approval_id": request.id},
                run_id=lease.run_id,
            )
        return request.id

    async def _apply_decisions(
        self, ctx: TenantContext, lease: Lease, state: HarnessState
    ) -> HarnessState:
        """On resume: run approved calls exactly as proposed; record refusals."""
        steps = list(state.steps)
        changed = False
        for i, step in enumerate(steps):
            records = list(step.tool_results)
            for j, record in enumerate(records):
                if record.status is not ToolStatus.APPROVAL_REQUIRED or record.approval_id is None:
                    continue
                resolved = await self._resolve(ctx, lease, step, record)
                if resolved is not None:
                    records[j] = resolved
                    changed = True
            steps[i] = step.model_copy(update={"tool_results": tuple(records)})
        if not changed:
            return state
        state = state.model_copy(update={"steps": tuple(steps)})
        usage = RunUsage(
            steps=state.usage.steps, tokens=state.usage.tokens, cost_usd=state.usage.cost_usd
        )
        self._d.executor.save_checkpoint(lease, state.model_dump(mode="json"), usage)
        return state

    async def _resolve(
        self, ctx: TenantContext, lease: Lease, step: StepRecord, record: ToolRecord
    ) -> ToolRecord | None:
        approval_id = record.approval_id or ""
        status = self._d.approvals.status(ctx, approval_id)
        if status is ApprovalStatus.PENDING:
            return None
        if status is not ApprovalStatus.APPROVED:
            return record.model_copy(
                update={"status": ToolStatus.DENIED, "rule_id": f"approval.{status.value}"}
            )
        use = next(u for u in step.tool_uses if u.id == record.tool_use_id)
        descriptor = self._d.tools.describe(ctx, use.name)
        if descriptor is None or sha256_hex(use.arguments) != record.args_hash:
            raise ConfigurationError("approved call no longer matches its tool or arguments")
        base = record.model_dump(
            include={"tool_use_id", "tool_name", "args_hash", "decision", "rule_id"}
        )
        key = f"{lease.run_id}:approved:{approval_id}"
        done = await self._invoke(
            ctx,
            lease,
            use=use,
            descriptor=descriptor,
            base=base,
            idempotency_key=key,
            approval_id=approval_id,
        )
        if done.retryable:
            # A human approved this action, so it must not quietly become an error the
            # model reads past. Leave the record pending in the checkpoint and let the
            # executor retry the run; the idempotency key makes a repeat safe (ADR-0026).
            raise ActionIncompleteError(
                "approved action did not complete",
                details={"approval_id": approval_id, "code": done.error_code or ""},
            )
        return done

    def _checkpoint(
        self, ctx: TenantContext, lease: Lease, state: HarnessState, step: StepRecord
    ) -> None:
        with self._d.tracer.span(SpanName.CHECKPOINT, tenant_id=ctx.tenant_id, run_id=lease.run_id):
            usage = RunUsage(
                steps=state.usage.steps, tokens=state.usage.tokens, cost_usd=state.usage.cost_usd
            )
            self._d.executor.save_checkpoint(lease, state.model_dump(mode="json"), usage)
        self._d.audit.append(
            ctx,
            action="run.step",
            payload={
                "step": step.index,
                "tools": [[r.tool_name, r.status.value, r.rule_id] for r in step.tool_results],
                "tokens": step.input_tokens + step.output_tokens,
                "final": state.final_answer is not None,
            },
            run_id=lease.run_id,
        )

    def _stop(
        self,
        ctx: TenantContext,
        lease: Lease,
        state: HarnessState,
        stop: termination.Termination,
    ) -> LoopOutcome:
        if stop.run_state is RunState.CANCELLED:
            return LoopOutcome(
                run_id=lease.run_id,
                state=RunState.CANCELLED,
                reason="cancelled",
                steps=len(state.steps),
            )
        return self._finish(ctx, lease, state, stop.run_state, stop.detail)

    def _finish(
        self,
        ctx: TenantContext,
        lease: Lease,
        state: HarnessState,
        target: RunState,
        reason: str,
    ) -> LoopOutcome:
        run = self._d.executor.finish(lease, target, reason)
        self._d.audit.append(
            ctx,
            action="run.finished",
            payload={"state": run.state.value, "reason": reason},
            run_id=lease.run_id,
        )
        return LoopOutcome(run_id=run.id, state=run.state, reason=reason, steps=len(state.steps))


def _denied(rule_id: str) -> dict[str, object]:
    return {"decision": Decision.DENY, "rule_id": rule_id, "status": ToolStatus.DENIED}


_UNAVAILABLE = _denied(TOOL_NOT_AVAILABLE)


def _approval_rationale(text: str) -> str:
    """The model's rationale for approvers, with a warning if it looks injected."""
    clean, flags = guardrails.sanitize(text.strip())
    prefix = FLAGGED_RATIONALE if flags else ""
    return (prefix + clean)[:MAX_APPROVAL_TEXT] or "(no rationale given)"


def _budget_stop(kind: BudgetKind, detail: str) -> termination.Termination:
    return termination.Termination(
        reason=termination.StopReason.BUDGET,
        run_state=RunState.FAILED,
        detail=detail,
        budget_kind=kind,
        escalate=True,
    )
