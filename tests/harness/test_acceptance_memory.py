"""Phase 2 acceptance suite on the in-memory executor."""

import pytest
from acceptance_suite import *  # noqa: F403

from securado.executor.memory import InMemoryExecutor


@pytest.fixture
def executor(ids, clock):
    return InMemoryExecutor(ids, clock)
