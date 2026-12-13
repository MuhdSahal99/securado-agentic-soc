from datetime import UTC, datetime

import pytest

from securado.common.clock import FrozenClock
from securado.common.ids import IdPrefix, SequentialIdFactory
from securado.harness.state import HarnessState


@pytest.fixture
def clock() -> FrozenClock:
    return FrozenClock(datetime(2026, 6, 1, 12, tzinfo=UTC))


@pytest.fixture
def ids() -> SequentialIdFactory:
    return SequentialIdFactory()


@pytest.fixture
def empty_state(clock, ids) -> HarnessState:
    return HarnessState(
        run_id=ids.new(IdPrefix.RUN),
        tenant_id="acme",
        task_id=ids.new(IdPrefix.TASK),
        started_at=clock.now(),
    )
