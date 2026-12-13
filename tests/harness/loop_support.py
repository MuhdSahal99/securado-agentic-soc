"""Wires a real AgentHarness to fakes behind the real interfaces."""

import asyncio
from dataclasses import dataclass
from decimal import Decimal
from pathlib import Path

from fakes import PRICES, FakeToolGateway

from securado.approvals.memory import InMemoryActionStore, InMemoryApprovalStore
from securado.audit.writer import InMemoryAuditSink
from securado.common.tenancy import ActorKind, TenantContext
from securado.contracts.task import Budget, Role, Task
from securado.gateways.llm.client import ModelTier
from securado.gateways.llm.config import LLMGatewayConfig, TierRoute
from securado.gateways.llm.fake import FAKE_MODEL, FakeLLM
from securado.gateways.llm.gateway import LLMGateway, LLMGatewayDeps
from securado.gateways.tool.ratelimit import InMemoryRateLimiter
from securado.harness.approvals import ApprovalConfig, ApprovalDeps, ApprovalService
from securado.harness.budgets import InMemoryTenantLedger, TenantLimits
from securado.harness.context import load_role_profile
from securado.harness.loop import AgentHarness, HarnessDeps
from securado.harness.policy import PolicyEngine, load_policy
from securado.harness.termination import StallConfig
from securado.harness.tracing import in_memory_tracer

ROOT = Path(__file__).parents[2]
CTX = TenantContext(tenant_id="acme", actor_id="analyst-1", actor_kind=ActorKind.HUMAN)
PROFILE = load_role_profile(ROOT / "configs" / "agents" / "investigation.yaml")
POLICY = PolicyEngine(load_policy(ROOT / "configs" / "policies" / "default.yaml"))


# One attempt, no fallback: harness tests see LLM errors exactly as scripted;
# retries and fallback are covered in tests/gateways/test_llm_gateway.py.
LLM_CONFIG = LLMGatewayConfig(
    tiers={tier: TierRoute(primary=FAKE_MODEL) for tier in ModelTier},
    prices=PRICES.prices,
    max_attempts=1,
    requests_per_minute=100_000,
)


async def _no_sleep(_seconds):
    return None


@dataclass
class Rig:
    harness: AgentHarness
    llm: FakeLLM
    tools: FakeToolGateway
    audit: InMemoryAuditSink
    spans: object
    ledger: InMemoryTenantLedger


def make_rig(
    executor,
    ids,
    clock,
    script,
    *,
    on_invoke=None,
    audit=None,
    ledger=None,
    stall=None,
    approvals=None,
):
    llm = FakeLLM(script)
    tools = FakeToolGateway(executor, ids, clock, on_invoke)
    audit = audit or InMemoryAuditSink(ids, clock)
    ledger = ledger or InMemoryTenantLedger(
        {}, default=TenantLimits(max_tokens_per_day=10_000_000, max_cost_usd_per_day=Decimal(100))
    )
    tracer, spans = in_memory_tracer()
    deps = HarnessDeps(
        executor=executor,
        llm=LLMGateway(
            LLMGatewayDeps(llm, LLM_CONFIG, InMemoryRateLimiter(clock), clock, _no_sleep)
        ),
        tools=tools,
        policy=POLICY,
        audit=audit,
        tracer=tracer,
        clock=clock,
        ids=ids,
        prices=PRICES,
        ledger=ledger,
        profiles={Role.INVESTIGATION: PROFILE},
        approvals=approvals
        or ApprovalService(
            ApprovalDeps(
                InMemoryApprovalStore(),
                InMemoryActionStore(),
                executor,
                audit,
                ids,
                clock,
                ApprovalConfig(),
            )
        ),
        stall=stall or StallConfig(),
    )
    return Rig(AgentHarness(deps), llm, tools, audit, spans, ledger)


def submit(executor, ids, clock, *, key="inc-1", role=Role.INVESTIGATION, parent=None, **budget):
    task = Task.new(
        CTX,
        ids,
        clock,
        objective="Investigate impossible travel for alice",
        role=role,
        budget=Budget(**budget),
        parent_run_id=parent,
        idempotency_key=key,
    )
    return executor.submit(CTX, task)


def once(rig, worker_id):
    """Run one leased run to its end (or None if nothing is queued)."""
    return asyncio.run(rig.harness.run_once(worker_id))
