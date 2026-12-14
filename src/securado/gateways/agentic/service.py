"""Agentic Gateway service: run lifecycle on top of the durable executor.

Creation is idempotent on the caller's Idempotency-Key, bounded by a
per-tenant active-run quota and a budget ceiling. Each action needs a scope
(runs:create, runs:read, runs:cancel) and is audited. RiskPulse still owns
case truth; this only manages execution state.
"""

from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import dataclass
from decimal import Decimal

from pydantic import Field, JsonValue

from securado.audit.writer import AuditSink
from securado.common.clock import Clock
from securado.common.errors import PolicyDeniedError, RateLimitedError, ValidationFailedError
from securado.common.ids import IdFactory
from securado.common.tenancy import TenantContext
from securado.contracts.base import Contract, IncidentId, UtcDatetime
from securado.contracts.run import TERMINAL_STATES, RunState
from securado.contracts.task import Budget, Role, Task
from securado.executor.interface import DurableExecutor, RunRecord

SCOPE_CREATE = "runs:create"
SCOPE_READ = "runs:read"
SCOPE_CANCEL = "runs:cancel"

Sleep = Callable[[float], Awaitable[None]]


class CreateRunRequest(Contract):
    objective: str = Field(min_length=1, max_length=4000)
    role: Role
    inputs: dict[str, JsonValue] = Field(default_factory=dict)
    budget: Budget = Field(default_factory=Budget)
    incident_id: IncidentId | None = None
    deadline: UtcDatetime | None = None


class RunView(Contract):
    run_id: str
    task_id: str
    role: Role
    state: RunState
    state_reason: str | None
    attempts: int
    steps: int
    tokens: int
    cost_usd: Decimal
    created_at: UtcDatetime
    updated_at: UtcDatetime | None


class AgenticQuotas(Contract):
    max_active_runs: int = Field(default=20, ge=1, le=10_000)
    max_budget: Budget = Field(default_factory=Budget)
    stream_poll_seconds: float = Field(default=1.0, gt=0, le=60)
    stream_max_seconds: float = Field(default=900.0, gt=0, le=3600)


def view(record: RunRecord) -> RunView:
    run = record.run
    return RunView(
        run_id=run.id,
        task_id=run.task_id,
        role=record.task.role,
        state=run.state,
        state_reason=run.state_reason,
        attempts=record.attempts,
        steps=run.steps,
        tokens=run.tokens,
        cost_usd=run.cost_usd,
        created_at=run.created_at,
        updated_at=run.updated_at,
    )


def _require(ctx: TenantContext, scope: str) -> None:
    if not ctx.has_scope(scope):
        raise PolicyDeniedError(f"missing scope {scope}", details={"scope": scope})


def _over_ceiling(budget: Budget, ceiling: Budget) -> list[str]:
    fields = budget.model_dump()
    limits = ceiling.model_dump()
    return sorted(name for name, value in fields.items() if value > limits[name])


@dataclass(frozen=True)
class AgenticDeps:
    executor: DurableExecutor
    audit: AuditSink
    ids: IdFactory
    clock: Clock
    quotas: AgenticQuotas


class AgenticGateway:
    def __init__(self, deps: AgenticDeps) -> None:
        self._d = deps

    @property
    def quotas(self) -> AgenticQuotas:
        return self._d.quotas

    def create(
        self, ctx: TenantContext, request: CreateRunRequest, idempotency_key: str
    ) -> tuple[RunView, bool]:
        """Return the run and whether this call created it."""
        _require(ctx, SCOPE_CREATE)
        if request.role is Role.ORCHESTRATOR:
            raise ValidationFailedError(
                "orchestrator runs start from an incident, not from a run request"
            )
        over = _over_ceiling(request.budget, self._d.quotas.max_budget)
        if over:
            raise ValidationFailedError(
                "budget above tenant ceiling", details={"fields": ",".join(over)}
            )
        if self._d.executor.count_active(ctx) >= self._d.quotas.max_active_runs:
            raise RateLimitedError("active run quota reached")
        task = Task.new(
            ctx,
            self._d.ids,
            self._d.clock,
            idempotency_key=idempotency_key,
            **request.model_dump(exclude_none=True, exclude={"budget"}),
            budget=request.budget,
        )
        run = self._d.executor.submit(ctx, task)
        created = run.task_id == task.id
        if created:
            payload: JsonValue = {"run_id": run.id, "task_id": task.id, "role": task.role.value}
            self._d.audit.append(ctx, action="run.created", payload=payload, run_id=run.id)
        return view(self._d.executor.get(ctx, run.id)), created

    def get(self, ctx: TenantContext, run_id: str) -> RunView:
        _require(ctx, SCOPE_READ)
        return view(self._d.executor.get(ctx, run_id))

    def cancel(self, ctx: TenantContext, run_id: str, reason: str) -> RunView:
        _require(ctx, SCOPE_CANCEL)
        self._d.executor.cancel(ctx, run_id, reason)
        self._d.audit.append(
            ctx, action="run.cancelled", payload={"run_id": run_id, "reason": reason}, run_id=run_id
        )
        return self.get(ctx, run_id)

    async def watch(self, ctx: TenantContext, run_id: str, sleep: Sleep) -> AsyncIterator[RunView]:
        """Yield the run on every change until it ends or the stream times out."""
        _require(ctx, SCOPE_READ)
        quotas = self._d.quotas
        started = self._d.clock.monotonic()
        last: RunView | None = None
        while True:
            current = self.get(ctx, run_id)
            if current != last:
                yield current
                last = current
            if current.state in TERMINAL_STATES:
                return
            if self._d.clock.monotonic() - started >= quotas.stream_max_seconds:
                return
            await sleep(quotas.stream_poll_seconds)
