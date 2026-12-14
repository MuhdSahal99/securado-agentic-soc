"""Same keys, two tenants: nothing is shared, replayed or rate-limited across tenants."""

import asyncio
from datetime import UTC, datetime
from decimal import Decimal

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from isolation_support import ACME, GLOBEX, build_world, person

from securado.audit.writer import verify_chain
from securado.common.clock import FrozenClock
from securado.common.errors import BudgetExceededError, NotFoundError, RateLimitedError
from securado.common.ids import SequentialIdFactory
from securado.contracts.incident import Severity
from securado.contracts.task import Budget, Role, Task
from securado.executor.memory import InMemoryExecutor
from securado.gateways.agentic.service import AgenticQuotas, CreateRunRequest
from securado.gateways.tool.idempotency import InMemoryIdempotencyStore
from securado.gateways.tool.ratelimit import InMemoryRateLimiter
from securado.harness.budgets import InMemoryTenantLedger, TenantLimits
from securado.orchestrator.intake import IncidentIntake
from securado.runtime.local import LocalOptions

NOW = datetime(2026, 6, 1, 8, tzinfo=UTC)


@pytest.fixture(scope="module")
def world():
    return build_world()


def test_same_idempotency_key_makes_one_run_per_tenant(world):
    body = {"objective": "Contain ws-042", "role": "investigation"}
    acme_again = world.call("post", "/v1/runs", "t-acme", body).json()
    theirs = world.call("post", "/v1/runs", "t-globex", body).json()
    assert acme_again["run_id"] == world.acme.run_id
    assert theirs["run_id"] != world.acme.run_id
    assert world.stack.executor.get(GLOBEX, theirs["run_id"]).run.tenant_id == "globex"


def test_same_dedupe_key_makes_one_orchestration_per_tenant(world):
    stack = world.stack
    case = asyncio.run(
        stack.riskpulse.create_case(
            GLOBEX, title="Globex case", severity=Severity.LOW, idempotency_key="c1"
        )
    )
    intake = IncidentIntake.model_validate(
        {
            "riskpulse_case_id": case.riskpulse_case_id,
            "source": "edr",
            "raw_assertion": "Beacon",
            "severity": "low",
            "dedupe_key": "alert-1",
        }
    )
    view = asyncio.run(stack.intake.receive(GLOBEX, intake))
    assert view.created
    assert view.run_id != world.acme.orchestration_id


def test_acme_case_id_cannot_start_globex_intake(world):
    intake = IncidentIntake.model_validate(
        {
            "riskpulse_case_id": world.acme.case_id,
            "source": "edr",
            "raw_assertion": "Beacon",
            "severity": "low",
            "dedupe_key": "alert-x",
        }
    )
    with pytest.raises(NotFoundError):
        asyncio.run(world.stack.intake.receive(GLOBEX, intake))


def test_tool_idempotency_keys_are_per_tenant():
    store = InMemoryIdempotencyStore()
    keys = ("run_x:case.add_note:abc",)
    assert store.begin("acme", keys, "h") is None
    # globex with the same key is a new call, not a replay or an in-flight clash
    assert store.begin("globex", keys, "other-hash") is None


def test_rate_limits_are_per_tenant():
    limiter = InMemoryRateLimiter(FrozenClock(NOW))
    while limiter.allow("acme", "evidence.query", 5):
        pass
    assert limiter.allow("globex", "evidence.query", 5)


def test_daily_budgets_are_per_tenant():
    ledger = InMemoryTenantLedger(
        {}, TenantLimits(max_tokens_per_day=100, max_cost_usd_per_day=Decimal(1))
    )
    ledger.charge("acme", NOW, tokens=100, cost_usd=Decimal(0))
    with pytest.raises(BudgetExceededError):
        ledger.check("acme", NOW)
    ledger.check("globex", NOW)


def test_active_run_quota_is_per_tenant():
    full = build_world(lambda _ids, _clock: LocalOptions(quotas=AgenticQuotas(max_active_runs=1)))
    stack = full.stack
    request = CreateRunRequest(objective="busy", role=Role.TRIAGE)
    # acme's scenario left one active orchestration, so acme is at quota
    with pytest.raises(RateLimitedError):
        stack.agentic.create(ACME, request, "q1")
    run, _ = stack.agentic.create(GLOBEX, request, "q1")
    assert run.run_id


def test_audit_chains_are_separate_and_each_verifies(world):
    acme_events = world.stack.audit.read(ACME)
    globex_events = world.stack.audit.read(GLOBEX)
    assert acme_events and globex_events
    for events in (acme_events, globex_events):
        assert verify_chain(events).ok
        assert events[0].seq == 0


TENANTS = st.sampled_from(["acme", "globex", "initech"])
KEYS = st.sampled_from(["k1", "k2", "k3"])


def _task(ids, clock, tenant: str, key: str) -> Task:
    return Task.new(
        person(tenant, "p", "runs:create"),
        ids,
        clock,
        role=Role.TRIAGE,
        objective="x",
        budget=Budget(),
        idempotency_key=key,
    )


@settings(max_examples=50, deadline=None)
@given(st.lists(st.tuples(TENANTS, KEYS), min_size=1, max_size=25))
def test_executor_never_mixes_tenants(submissions):
    ids, clock = SequentialIdFactory(), FrozenClock(NOW)
    executor = InMemoryExecutor(ids, clock)
    runs: dict[tuple[str, str], str] = {}
    for tenant, key in submissions:
        ctx = person(tenant, "p", "runs:create")
        run = executor.submit(ctx, _task(ids, clock, tenant, key))
        assert run.tenant_id == tenant
        assert runs.setdefault((tenant, key), run.id) == run.id
    for (tenant, _key), run_id in runs.items():
        for other in {"acme", "globex", "initech"} - {tenant}:
            with pytest.raises(NotFoundError):
                executor.get(person(other, "p"), run_id)
        expected = sum(1 for t, _ in runs if t == tenant)
        assert executor.count_active(person(tenant, "p")) == expected
