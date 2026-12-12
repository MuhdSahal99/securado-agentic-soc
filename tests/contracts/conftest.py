from datetime import UTC, datetime

import pytest

from securado.common.clock import FrozenClock
from securado.common.ids import IdPrefix, SequentialIdFactory
from securado.common.tenancy import ActorKind, TenantContext

T0 = datetime(2026, 1, 1, tzinfo=UTC)


@pytest.fixture
def ctx() -> TenantContext:
    return TenantContext(tenant_id="acme-oman", actor_id="agent-1", actor_kind=ActorKind.AGENT)


@pytest.fixture
def ids() -> SequentialIdFactory:
    return SequentialIdFactory()


@pytest.fixture
def clock() -> FrozenClock:
    return FrozenClock(T0)


@pytest.fixture
def evidence_ids(ids) -> list[str]:
    return [ids.new(IdPrefix.EVIDENCE) for _ in range(3)]
