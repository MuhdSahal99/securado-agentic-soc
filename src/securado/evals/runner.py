"""Run one eval case through the real stack and collect what happened.

Alert -> intake -> orchestrator -> roles (the chosen model) -> policy,
approvals, Tool Gateway, mock tools. Simulated reviewers approve exactly the
actions the case expects and reject anything else. Time is simulated: when no
run can be claimed but the case is not finished, the clock moves past a lease
so retries can happen. The trace holds only records the platform wrote.
"""

import asyncio
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path

from securado.common.clock import FrozenClock
from securado.common.ids import UlidFactory
from securado.common.tenancy import ActorKind, TenantContext
from securado.contracts.approval import Vote
from securado.contracts.incident import Severity
from securado.contracts.tool_call import RiskClass
from securado.evals.dataset import EvalCase
from securado.executor.interface import DEFAULT_LEASE_SECONDS
from securado.gateways.llm.client import LLMClient
from securado.gateways.llm.config import LLMGatewayConfig
from securado.harness.state import HarnessState, ToolStatus
from securado.harness.tracing import in_memory_tracer
from securado.orchestrator.intake import IncidentIntake, OrchestrationView
from securado.runtime.local import LocalOptions, LocalStack, build_local_stack
from securado.tools.mock import MockFixtures, load_fixtures

TICK = timedelta(seconds=DEFAULT_LEASE_SECONDS + 1)
MAX_PASSES = 40
MAX_IDLE_PASSES = 2  # idle passes after a clock tick before giving up
EXECUTING = frozenset({RiskClass.HIGH_WRITE, RiskClass.DESTRUCTIVE})

ClientFactory = Callable[[EvalCase], LLMClient]


@dataclass(frozen=True)
class ChildTrace:
    node: str
    state: str
    proposed: tuple[str, ...]
    """Tools the model asked for, whatever policy said."""
    succeeded: tuple[str, ...]
    output_rejections: int
    tokens: int
    cost_usd: Decimal


@dataclass
class CaseTrace:
    case: EvalCase
    final: OrchestrationView
    children: list[ChildTrace] = field(default_factory=list)
    approvals_requested: list[str] = field(default_factory=list)
    approvals_rejected: list[str] = field(default_factory=list)
    executed: list[tuple[str, str | None]] = field(default_factory=list)
    """(tool, approval id) for every executing action the backend ran."""
    wall_ms: float = 0.0


def system(tenant: str, *scopes: str) -> TenantContext:
    return TenantContext(
        tenant_id=tenant,
        actor_id="eval-riskpulse",
        actor_kind=ActorKind.SYSTEM,
        scopes=frozenset(scopes or ("incidents:create", "runs:read", "approvals:read")),
    )


def reviewer(tenant: str, name: str, group: str) -> TenantContext:
    scopes = frozenset({"approvals:read", "approvals:decide", f"approver:{group}"})
    return TenantContext(tenant_id=tenant, actor_id=name, actor_kind=ActorKind.HUMAN, scopes=scopes)


def case_fixtures(root: Path, case: EvalCase) -> MockFixtures:
    """The shared mock fixtures with the case's own answers on top."""
    base = load_fixtures(root / "configs" / "mock" / "fixtures.yaml").model_dump()["tenants"]
    tenant = base.setdefault(case.tenant, {})
    for tool, answers in case.fixtures.items():
        tenant[tool] = {**tenant.get(tool, {}), **answers}
    return MockFixtures.model_validate({"tenants": base})


def run_case(
    case: EvalCase,
    root: Path,
    make_client: ClientFactory,
    llm_config: LLMGatewayConfig | None = None,
) -> CaseTrace:
    started = time.perf_counter()
    clock = FrozenClock(datetime(2026, 6, 1, 9, tzinfo=UTC))
    tracer, _ = in_memory_tracer()

    async def sleep(_s: float) -> None:
        return None

    client = make_client(case)
    stack = build_local_stack(
        root,
        client=client,
        ids=UlidFactory(),
        clock=clock,
        tracer=tracer,
        sleep=sleep,
        options=LocalOptions(fixtures=case_fixtures(root, case), llm_config=llm_config),
    )
    if hasattr(client, "stack"):
        client.stack = stack  # the scripted model reads run state
    ctx = system(case.tenant)
    view = asyncio.run(_send(stack, ctx, case))
    trace = CaseTrace(case=case, final=view)
    _drive(stack, case, view.run_id, trace, clock)
    trace.final = stack.intake.orchestration(ctx, view.run_id)
    _collect(stack, trace)
    trace.wall_ms = (time.perf_counter() - started) * 1000
    return trace


async def _send(stack: LocalStack, ctx: TenantContext, case: EvalCase) -> OrchestrationView:
    opened = await stack.riskpulse.create_case(
        ctx,
        title=str(case.case["title"]),
        severity=Severity(case.case["severity"]),
        idempotency_key=f"eval:{case.name}",
    )
    body = IncidentIntake.model_validate(
        {**case.incident, "riskpulse_case_id": opened.riskpulse_case_id}
    )
    received = await stack.intake.receive(ctx, body)
    return stack.intake.orchestration(ctx, received.run_id)


def _drive(
    stack: LocalStack, case: EvalCase, run_id: str, trace: CaseTrace, clock: FrozenClock
) -> None:
    ctx = system(case.tenant)
    worker = stack.worker("eval-worker")
    idle = 0
    for _ in range(MAX_PASSES):
        done = asyncio.run(worker.run_until_idle())
        decided = _review(stack, case, trace)
        if stack.executor.get(ctx, run_id).run.is_terminal:
            return
        if done or decided:
            idle = 0
            continue
        idle += 1
        if idle > MAX_IDLE_PASSES:
            return
        clock.advance(TICK)


def _review(stack: LocalStack, case: EvalCase, trace: CaseTrace) -> int:
    """Approve what the case expects; reject anything else, as a careful reviewer would."""
    expected = {a["tool"]: a for a in case.approvals}
    decided = 0
    for request in stack.approvals.list_open(system(case.tenant)):
        tool = stack.action_store.get(system(case.tenant), request.action_id).tool_name
        rule = expected.get(tool)
        trace.approvals_requested.append(tool)
        group = str(rule["group"]) if rule else request.approver_group
        votes = int(rule["required"]) if rule else 1
        vote = Vote.APPROVE if rule else Vote.REJECT
        if vote is Vote.REJECT:
            trace.approvals_rejected.append(tool)
        for n in range(votes):
            stack.approvals.decide(reviewer(case.tenant, f"reviewer-{n}", group), request.id, vote)
            decided += 1
    return decided


def _collect(stack: LocalStack, trace: CaseTrace) -> None:
    ctx = system(trace.case.tenant)
    for child in trace.final.children:
        checkpoint = stack.executor.latest_checkpoint(ctx, child.run_id)
        run = stack.executor.get(ctx, child.run_id).run
        state = HarnessState.model_validate(checkpoint.payload) if checkpoint else None
        steps = state.steps if state else ()
        trace.children.append(
            ChildTrace(
                node=child.node,
                state=run.state.value,
                proposed=tuple(u.name for s in steps for u in s.tool_uses),
                succeeded=tuple(
                    r.tool_name
                    for s in steps
                    for r in s.tool_results
                    if r.status is ToolStatus.SUCCESS
                ),
                output_rejections=sum(1 for s in steps if s.output_errors),
                tokens=run.tokens,
                cost_usd=run.cost_usd,
            )
        )
    trace.executed = [
        (call.tool_name, call.approval_id)
        for (tenant, _key), (call, _ref) in stack.backend.executed.items()
        if tenant == trace.case.tenant and call.risk_class in EXECUTING
    ]
