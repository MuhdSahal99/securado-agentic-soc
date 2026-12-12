from datetime import UTC, datetime

import pytest

from securado.audit.writer import InMemoryAuditSink
from securado.common.clock import FrozenClock
from securado.common.ids import SequentialIdFactory


@pytest.fixture
def clock() -> FrozenClock:
    return FrozenClock(datetime(2026, 1, 1, tzinfo=UTC))


@pytest.fixture
def sink(clock) -> InMemoryAuditSink:
    return InMemoryAuditSink(SequentialIdFactory(), clock)
