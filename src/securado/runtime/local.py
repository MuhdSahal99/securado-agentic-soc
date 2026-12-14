"""Local stack: the real harness and gateways over in-memory stores and mock
tools (Phase 3 batch 6). Used by acceptance tests and local runs.

Everything goes through the Agentic Gateway (runs), the LLM Gateway (model)
and the Tool Gateway (tools). Swap the executor and audit sink for Postgres
ones, or the LLM client for Bedrock, without touching anything else.
"""

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from decimal import Decimal
from pathlib import Path

from securado.approvals.gate import ApprovalGate
from securado.approvals.interface import ActionStore, ApprovalStore
from securado.approvals.memory import InMemoryActionStore, InMemoryApprovalStore
from securado.audit.writer import AuditSink, InMemoryAuditSink
from securado.common.clock import Clock
from securado.common.ids import IdFactory
from securado.contracts.task import Role
from securado.executor.interface import DurableExecutor
from securado.executor.memory import InMemoryExecutor
from securado.gateways.agentic.auth import Authenticator
from securado.gateways.agentic.service import AgenticDeps, AgenticGateway, AgenticQuotas
from securado.gateways.llm.client import LLMClient
from securado.gateways.llm.config import LLMGatewayConfig, load_llm_config
from securado.gateways.llm.gateway import LLMGateway, LLMGatewayDeps, Sleep
from securado.gateways.mcp.dispatch import DispatchDeps, GovernedDispatcher
from securado.gateways.mcp.server import McpServerDeps, McpSessions
from securado.gateways.tool.adapter import ToolAdapter
from securado.gateways.tool.gateway import RegistryToolGateway, ToolGatewayDeps
from securado.gateways.tool.idempotency import InMemoryIdempotencyStore
from securado.gateways.tool.ratelimit import InMemoryRateLimiter
from securado.gateways.tool.registry import load_registry
from securado.harness.approvals import ApprovalConfig, ApprovalDeps, ApprovalService
from securado.harness.budgets import InMemoryTenantLedger, TenantLimits
from securado.harness.context import RoleProfile, load_role_profile
from securado.harness.loop import AgentHarness, HarnessDeps
from securado.harness.policy import PolicyEngine, load_policy
from securado.harness.termination import StallConfig
from securado.harness.tracing import RunTracer
from securado.hypotheses.engine import StubHypothesisEngine, load_seed_config
from securado.orchestrator.actions import ActionDeps
from securado.orchestrator.delegation import DelegationDeps, Delegator
from securado.orchestrator.functions import STEP_FUNCTIONS
from securado.orchestrator.intake import IntakeDeps, IntakeService
from securado.orchestrator.runner import Orchestrator, OrchestratorDeps
from securado.orchestrator.workflow import WorkflowCatalog, load_workflows
from securado.riskpulse_client.interface import RiskPulseClient
from securado.riskpulse_client.mock import MockRiskPulse
from securado.riskpulse_client.rp360.client import Rp360Client
from securado.riskpulse_client.rp360.riskpulse import Rp360RiskPulse
from securado.runtime.worker import Worker, WorkerDeps
from securado.tools.mock import (
    MockActionBackend,
    MockFixtures,
    build_mock_adapters,
    load_fixtures,
)
from securado.tools.rp360 import build_rp360_adapters


@dataclass(frozen=True)
class LocalOptions:
    llm_config: LLMGatewayConfig | None = None
    quotas: AgenticQuotas = field(default_factory=AgenticQuotas)
    tenant_limits: TenantLimits = field(
        default_factory=lambda: TenantLimits(
            max_tokens_per_day=5_000_000, max_cost_usd_per_day=Decimal(50)
        )
    )
    stall: StallConfig = field(default_factory=StallConfig)
    executor: DurableExecutor | None = None
    audit: AuditSink | None = None
    approval_store: ApprovalStore | None = None
    action_store: ActionStore | None = None
    approval_config: ApprovalConfig = field(default_factory=ApprovalConfig)
    fixtures: MockFixtures | None = None
    """Mock read-tool answers; configs/mock/fixtures.yaml when None."""
    backend: MockActionBackend | None = None
    """Mock action backend; a fresh one when None."""
    wrap_adapter: Callable[[str, ToolAdapter], ToolAdapter] | None = None
    """Drill seam: wrap each tool adapter (by tool name), e.g. to inject faults."""
    rp360: Rp360Client | None = None
    """RP360 mode (ADR-0033): RP360 is the case system and the only tool backend.
    No mock tool is offered, so agents never mix mock evidence with real data."""
    rp360_read_only: bool = False
    """Replay mode (ADR-0034): RP360 read tools only."""


@dataclass(frozen=True)
class LocalStack:
    executor: DurableExecutor
    audit: AuditSink
    riskpulse: RiskPulseClient
    backend: MockActionBackend
    tools: RegistryToolGateway
    llm: LLMGateway
    harness: AgentHarness
    agentic: AgenticGateway
    approvals: ApprovalService
    approval_store: ApprovalStore
    action_store: ActionStore
    policy: PolicyEngine
    profiles: Mapping[Role, RoleProfile]
    ids: IdFactory
    clock: Clock
    catalog: WorkflowCatalog
    orchestrator: Orchestrator
    intake: IntakeService

    def worker(self, worker_id: str = "local-worker") -> Worker:
        """A worker that drives agent and orchestrator runs on this stack."""
        return Worker(WorkerDeps(self.executor, self.harness, self.orchestrator), worker_id)

    def mcp_sessions(self, auth: Authenticator) -> McpSessions:
        """MCP server sessions over this stack's gateways and policy."""
        dispatcher = GovernedDispatcher(
            DispatchDeps(self.tools, self.policy, self.approvals, self.audit, self.ids, self.clock)
        )
        return McpSessions(
            McpServerDeps(
                auth, self.executor, dispatcher, self.profiles, self.audit, self.ids, self.clock
            )
        )


def build_local_stack(
    root: Path,
    *,
    client: LLMClient,
    ids: IdFactory,
    clock: Clock,
    tracer: RunTracer,
    sleep: Sleep,
    options: LocalOptions | None = None,
) -> LocalStack:
    opts = options or LocalOptions()
    configs = root / "configs"
    executor = opts.executor or InMemoryExecutor(ids, clock)
    audit = opts.audit or InMemoryAuditSink(ids, clock)
    approval_store = opts.approval_store or InMemoryApprovalStore()
    action_store = opts.action_store or InMemoryActionStore()
    approvals = ApprovalService(
        ApprovalDeps(
            approval_store, action_store, executor, audit, ids, clock, opts.approval_config
        )
    )
    backend = opts.backend or MockActionBackend()
    riskpulse: RiskPulseClient
    if opts.rp360 is not None:
        rp360_case = Rp360RiskPulse(opts.rp360, clock)
        riskpulse = rp360_case
        adapters = build_rp360_adapters(
            client=opts.rp360,
            riskpulse=rp360_case,
            ids=ids,
            clock=clock,
            read_only=opts.rp360_read_only,
        )
    else:
        riskpulse = MockRiskPulse(clock)
        adapters = build_mock_adapters(
            fixtures=opts.fixtures or load_fixtures(configs / "mock" / "fixtures.yaml"),
            riskpulse=riskpulse,
            backend=backend,
            ids=ids,
            clock=clock,
        )
    if opts.wrap_adapter is not None:
        adapters = {name: opts.wrap_adapter(name, a) for name, a in adapters.items()}
    tools = RegistryToolGateway(
        ToolGatewayDeps(
            registry=load_registry(configs / "tools"),
            adapters=adapters,
            executor=executor,
            idempotency=InMemoryIdempotencyStore(),
            limiter=InMemoryRateLimiter(clock),
            audit=audit,
            clock=clock,
            ids=ids,
            approvals=ApprovalGate(approval_store, action_store, clock),
        )
    )
    llm_config = opts.llm_config or load_llm_config(configs / "llm" / "models.yaml")
    llm = LLMGateway(LLMGatewayDeps(client, llm_config, InMemoryRateLimiter(clock), clock, sleep))
    profiles = {
        p.role: p
        for p in (load_role_profile(f) for f in sorted((configs / "agents").glob("*.yaml")))
    }
    policy = PolicyEngine(load_policy(configs / "policies" / "default.yaml"))
    ledger = InMemoryTenantLedger({}, default=opts.tenant_limits)
    harness = AgentHarness(
        HarnessDeps(
            executor=executor,
            llm=llm,
            tools=tools,
            policy=policy,
            audit=audit,
            tracer=tracer,
            clock=clock,
            ids=ids,
            prices=llm_config.price_table(),
            ledger=ledger,
            profiles=profiles,
            approvals=approvals,
            stall=opts.stall,
        )
    )
    agentic = AgenticGateway(AgenticDeps(executor, audit, ids, clock, opts.quotas))
    catalog = load_workflows(configs / "workflows", profiles, set(STEP_FUNCTIONS))
    orchestrator = Orchestrator(
        OrchestratorDeps(
            executor=executor,
            actions=ActionDeps(
                delegator=Delegator(DelegationDeps(executor, profiles, audit, ids, clock)),
                approvals=approvals,
                llm=llm,
                prices=llm_config.price_table(),
                ledger=ledger,
                clock=clock,
            ),
            catalog=catalog,
            audit=audit,
            tracer=tracer,
            clock=clock,
        )
    )
    hypotheses = StubHypothesisEngine(
        load_seed_config(configs / "hypotheses" / "seeds.yaml"), ids, clock
    )
    intake = IntakeService(
        IntakeDeps(executor, catalog, riskpulse, hypotheses, audit, ids, clock, opts.quotas)
    )
    return LocalStack(
        executor,
        audit,
        riskpulse,
        backend,
        tools,
        llm,
        harness,
        agentic,
        approvals,
        approval_store,
        action_store,
        policy,
        profiles,
        ids,
        clock,
        catalog,
        orchestrator,
        intake,
    )
