"""Many tenants, many incidents, competing worker threads, simulated approvers.

The whole platform runs for real (intake, orchestrator, harness, policy,
approvals, Tool Gateway, mock tools, executor); only the model is scripted,
so the numbers measure platform overhead and correctness under concurrency,
not model latency. Time is simulated: when every worker is idle but work
remains (a retry waiting for its lease to expire, a rate-limit bucket to
refill), the driver moves the clock on. Wall-clock time is measured too.
"""

import asyncio
import copy
import json
import statistics
import threading
import time
from collections import Counter
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from use_case_suite import approver
from use_case_support import (
    ROOT,
    NodeScriptedLLM,
    UseCase,
    intake_body,
    load_use_case,
)

from securado.audit.writer import verify_chain
from securado.common.clock import FrozenClock
from securado.common.ids import UlidFactory
from securado.common.tenancy import ActorKind, TenantContext
from securado.contracts.approval import Vote
from securado.contracts.incident import Severity
from securado.contracts.run import RunState
from securado.gateways.agentic.service import AgenticQuotas
from securado.gateways.llm.client import LLMRequest, LLMResponse
from securado.harness.tracing import in_memory_tracer
from securado.orchestrator.state import WORKFLOW_KEY
from securado.runtime.local import LocalOptions, LocalStack, build_local_stack
from securado.tools.mock import MockFixtures, load_fixtures

USE_CASES = ("impossible_travel", "malware_on_host")
TICK = timedelta(seconds=61)  # past a lease; refills a per-minute bucket


@dataclass(frozen=True)
class LoadConfig:
    tenants: int = 6
    incidents_per_tenant: int = 2
    workers: int = 4
    noisy_tenant_incidents: int = 0
    """Extra incidents for one tenant, to see if it slows the others down."""
    tenant_prefix: str = "t"
    """Postgres audit is append-only: give each run its own tenants to count cleanly."""
    max_ticks: int = 200
    wall_timeout_seconds: float = 300.0


@dataclass
class LoadReport:
    config: dict[str, Any]
    incidents: int = 0
    wall_seconds: float = 0.0
    incidents_per_second: float = 0.0
    runs: int = 0
    llm_calls: int = 0
    tool_calls: int = 0
    ticks: int = 0
    wall_latency_p50_ms: float = 0.0
    wall_latency_p95_ms: float = 0.0
    sim_latency_by_tenant_max_s: dict[str, float] = field(default_factory=dict)
    outcomes: dict[str, int] = field(default_factory=dict)
    audit_actions: dict[str, int] = field(default_factory=dict)
    problems: list[str] = field(default_factory=list)

    def write(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(asdict(self), indent=2, sort_keys=True) + "\n")


def tenant_ids(cfg: LoadConfig) -> list[str]:
    return [f"{cfg.tenant_prefix}{i:03d}" for i in range(cfg.tenants)]


def ctx(tenant: str, *scopes: str) -> TenantContext:
    return TenantContext(
        tenant_id=tenant,
        actor_id="riskpulse",
        actor_kind=ActorKind.SYSTEM,
        scopes=frozenset(scopes or {"incidents:create", "runs:read", "approvals:read"}),
    )


def fixtures_for(tenants: list[str]) -> MockFixtures:
    """Every load tenant gets a copy of acme's fixtures (tenant-scoped lookups)."""
    base = load_fixtures(ROOT / "configs" / "mock" / "fixtures.yaml").model_dump()["tenants"]
    return MockFixtures.model_validate(
        {"tenants": {t: copy.deepcopy(base["acme"]) for t in tenants}}
    )


class RoutedLLM:
    """One scripted model per use case, chosen by the run's workflow."""

    def __init__(self, use_cases: dict[str, UseCase]) -> None:
        self.by_workflow = {uc.workflow: NodeScriptedLLM(uc) for uc in use_cases.values()}
        self.stack: Any = None
        self.calls = 0
        self._lock = threading.Lock()

    def attach(self, stack: LocalStack) -> None:
        self.stack = stack
        for model in self.by_workflow.values():
            model.stack = stack

    async def complete(self, request: LLMRequest) -> LLMResponse:
        with self._lock:
            self.calls += 1
        tenant = ctx(request.tenant_id)
        task = self.stack.executor.get(tenant, request.run_id).task
        parent = self.stack.executor.get(tenant, task.parent_run_id).task
        return await self.by_workflow[str(parent.inputs[WORKFLOW_KEY])].complete(request)


@dataclass
class Submitted:
    tenant: str
    use_case: UseCase
    run_id: str
    case_id: str
    wall_start: float
    sim_start: datetime
    wall_done: float | None = None
    sim_done: datetime | None = None


def build(cfg: LoadConfig, options: Callable[[Any, Any], LocalOptions] | None = None):
    tenants = tenant_ids(cfg)
    use_cases = {name: load_use_case(name) for name in USE_CASES}
    model = RoutedLLM(use_cases)
    clock = FrozenClock(datetime(2026, 6, 1, 9, tzinfo=UTC))
    ids = UlidFactory()
    tracer, _ = in_memory_tracer()

    async def sleep(_s: float) -> None:
        return None

    base = options(ids, clock) if options else LocalOptions()
    opts = LocalOptions(
        **{
            **base.__dict__,
            "fixtures": fixtures_for(tenants),
            "quotas": AgenticQuotas(max_active_runs=10_000),
        }
    )
    stack = build_local_stack(
        ROOT, client=model, ids=ids, clock=clock, tracer=tracer, sleep=sleep, options=opts
    )
    model.attach(stack)
    return stack, model, use_cases, clock


def submit_all(
    stack: LocalStack, cfg: LoadConfig, use_cases: dict[str, UseCase]
) -> list[Submitted]:
    out: list[Submitted] = []
    tenants = tenant_ids(cfg)
    plan = [(t, n) for t in tenants for n in range(cfg.incidents_per_tenant)]
    plan += [(tenants[0], cfg.incidents_per_tenant + n) for n in range(cfg.noisy_tenant_incidents)]
    for tenant, n in plan:
        use_case = use_cases[USE_CASES[n % len(USE_CASES)]]
        caller = ctx(tenant)
        case = asyncio.run(
            stack.riskpulse.create_case(
                caller,
                title=use_case.case["title"],
                severity=Severity(use_case.case["severity"]),
                idempotency_key=f"case-{n}",
            )
        )
        body = intake_body(use_case, case.riskpulse_case_id).model_copy(
            update={"dedupe_key": f"{use_case.incident['dedupe_key']}-{n}"}
        )
        started = time.perf_counter()
        view = asyncio.run(stack.intake.receive(caller, body))
        out.append(
            Submitted(
                tenant, use_case, view.run_id, case.riskpulse_case_id, started, stack.clock.now()
            )
        )
    return out


class Fleet:
    """Worker threads that lease and drive runs until told to stop."""

    def __init__(self, stack: LocalStack, size: int) -> None:
        self.stack = stack
        self.stop = threading.Event()
        self.busy = [False] * size
        self.leases = [0] * size
        self.errors: list[BaseException] = []
        self.threads = [
            threading.Thread(target=self._run, args=(i,), daemon=True) for i in range(size)
        ]

    def start(self) -> None:
        for t in self.threads:
            t.start()

    def _run(self, i: int) -> None:
        worker = self.stack.worker(f"load-{i}")
        loop = asyncio.new_event_loop()
        try:
            while not self.stop.is_set():
                lease = self.stack.executor.acquire(worker.worker_id)
                if lease is None:
                    self.busy[i] = False
                    time.sleep(0.002)
                    continue
                self.busy[i] = True
                self.leases[i] += 1
                loop.run_until_complete(worker.drive(lease))
        except BaseException as exc:
            self.errors.append(exc)
        finally:
            loop.close()

    def join(self) -> None:
        self.stop.set()
        for t in self.threads:
            t.join(timeout=30)

    def total_leases(self) -> int:
        return sum(self.leases)


def approve_open(stack: LocalStack, tenants: list[str], groups: dict[str, tuple[str, int]]) -> int:
    decided = 0
    for tenant in tenants:
        for request in stack.approvals.list_open(ctx(tenant)):
            action = stack.action_store.get(ctx(tenant), request.action_id)
            group, required = groups[action.tool_name]
            for k in range(required - len(request.decisions)):
                lead = approver(f"lead-{k}", group).model_copy(update={"tenant_id": tenant})
                stack.approvals.decide(lead, request.id, Vote.APPROVE)
                decided += 1
    return decided


def run_load(
    cfg: LoadConfig, options: Callable[[Any, Any], LocalOptions] | None = None
) -> tuple[LoadReport, LocalStack, list[Submitted]]:
    stack, model, use_cases, clock = build(cfg, options)
    tenants = tenant_ids(cfg)
    groups = {
        a["tool"]: (a["group"], a["required"]) for uc in use_cases.values() for a in uc.approvals
    }
    report = LoadReport(config=asdict(cfg))
    wall0 = time.perf_counter()
    submitted = submit_all(stack, cfg, use_cases)
    fleet = Fleet(stack, cfg.workers)
    fleet.start()
    pending = {s.run_id: s for s in submitted}
    idle_rounds = 0
    try:
        while pending and time.perf_counter() - wall0 < cfg.wall_timeout_seconds:
            progressed = approve_open(stack, tenants, groups) > 0
            progressed = stack.approvals.sweep() > 0 or progressed  # as a deployed sweeper would
            before = fleet.total_leases()
            time.sleep(0.01)
            for run_id, sub in list(pending.items()):
                if stack.executor.get(ctx(sub.tenant), run_id).run.is_terminal:
                    sub.wall_done, sub.sim_done = time.perf_counter(), clock.now()
                    del pending[run_id]
                    progressed = True
            progressed = progressed or fleet.total_leases() != before or any(fleet.busy)
            idle_rounds = 0 if progressed else idle_rounds + 1
            if idle_rounds >= 3:
                if report.ticks >= cfg.max_ticks:
                    break
                clock.advance(TICK)
                report.ticks += 1
                idle_rounds = 0
    finally:
        fleet.join()
    report.wall_seconds = time.perf_counter() - wall0
    _summarize(report, stack, model, submitted, pending=pending, fleet=fleet)
    return report, stack, submitted


def _summarize(report, stack, model, submitted, *, pending, fleet) -> None:
    report.incidents = len(submitted)
    report.incidents_per_second = round(report.incidents / max(report.wall_seconds, 1e-9), 2)
    report.llm_calls = model.calls
    report.runs = fleet.total_leases()
    done = [s for s in submitted if s.wall_done is not None]
    lat = sorted((s.wall_done - s.wall_start) * 1000 for s in done)
    if lat:
        report.wall_latency_p50_ms = round(statistics.median(lat), 1)
        report.wall_latency_p95_ms = round(lat[max(0, int(len(lat) * 0.95) - 1)], 1)
    for s in done:
        sim = (s.sim_done - s.sim_start).total_seconds()
        report.sim_latency_by_tenant_max_s[s.tenant] = max(
            report.sim_latency_by_tenant_max_s.get(s.tenant, 0.0), sim
        )
    outcomes: Counter[str] = Counter()
    actions: Counter[str] = Counter()
    for tenant in sorted({s.tenant for s in submitted}):
        events = stack.audit.read(ctx(tenant))
        actions.update(e.action for e in events)
        if not verify_chain(events).ok:
            report.problems.append(f"audit chain broken for {tenant}")
    for s in submitted:
        view = stack.intake.orchestration(ctx(s.tenant), s.run_id)
        key = f"{view.state.value}:{view.verdict.verdict if view.verdict else '-'}"
        outcomes[key] += 1
        if view.state is not RunState.SUCCEEDED or view.verdict is None:
            report.problems.append(f"{s.tenant}/{s.run_id} ended {view.state.value}")
        elif view.verdict.verdict != s.use_case.expected["verdict"] or view.verdict.escalate:
            report.problems.append(f"{s.tenant}/{s.run_id} verdict {view.verdict.verdict}")
    report.tool_calls = actions["tool.invoked"]
    report.outcomes = dict(outcomes)
    report.audit_actions = dict(sorted(actions.items()))
    executed = Counter(tenant for (tenant, _key) in stack.backend.executed)
    for tenant in {s.tenant for s in submitted}:
        expected = sum(1 for s in submitted if s.tenant == tenant)
        if executed[tenant] != expected:
            report.problems.append(f"{tenant}: {executed[tenant]} actions for {expected} incidents")
    if pending:
        report.problems.append(f"{len(pending)} incidents never finished")
    report.problems += [f"worker crashed: {e!r}" for e in fleet.errors]
