from datetime import UTC, datetime

import pytest

from securado.audit.writer import InMemoryAuditSink
from securado.common.clock import FrozenClock
from securado.common.ids import SequentialIdFactory
from securado.common.tenancy import ActorKind, TenantContext


@pytest.fixture
def clock():
    return FrozenClock(datetime(2026, 6, 1, 8, tzinfo=UTC))


@pytest.fixture
def ids():
    return SequentialIdFactory()


@pytest.fixture
def ctx():
    return TenantContext(tenant_id="acme", actor_id="orchestrator", actor_kind=ActorKind.SYSTEM)


@pytest.fixture
def audit(ids, clock):
    return InMemoryAuditSink(ids, clock)
