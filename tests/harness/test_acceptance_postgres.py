"""Phase 2 acceptance suite on the Postgres executor (integration).

Needs SECURADO_DATABASE_URL. Truncates the runtime tables: test database only.
"""

import os

import psycopg
import pytest
from acceptance_suite import *  # noqa: F403

from securado.executor.postgres import PostgresExecutor, ensure_schema

DSN = os.environ.get("SECURADO_DATABASE_URL", "")
pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(not DSN, reason="SECURADO_DATABASE_URL not set"),
]


@pytest.fixture
def executor(ids, clock):
    ensure_schema(DSN)
    with psycopg.connect(DSN) as conn:
        conn.execute("TRUNCATE run_checkpoints, runs")
    return PostgresExecutor(DSN, ids, clock)
