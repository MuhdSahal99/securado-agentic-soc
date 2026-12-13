from datetime import UTC, datetime

import pytest

from securado.common.clock import FrozenClock
from securado.common.ids import SequentialIdFactory
from securado.common.tenancy import ActorKind, TenantContext
from securado.contracts.task import Budget, Role, Task
from securado.executor.memory import InMemoryExecutor


def tenant(tenant_id):
    return TenantContext(tenant_id=tenant_id, actor_id="analyst-1", actor_kind=ActorKind.HUMAN)


@pytest.fixture
def clock():
    return FrozenClock(datetime(2026, 6, 1, 12, tzinfo=UTC))


@pytest.fixture
def ids():
    return SequentialIdFactory()


@pytest.fixture
def ctx():
    return tenant("acme")


@pytest.fixture
def executor(ids, clock):
    return InMemoryExecutor(ids, clock)


@pytest.fixture
def make_task(ids, clock):
    def make(ctx, key="inc-1", max_retries=2):
        return Task.new(
            ctx,
            ids,
            clock,
            objective="investigate",
            role=Role.INVESTIGATION,
            budget=Budget(max_retries=max_retries),
            idempotency_key=key,
        )

    return make
