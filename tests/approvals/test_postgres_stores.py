"""The shared store contract against Postgres, plus a concurrent-approver check.

Integration: needs SECURADO_DATABASE_URL. Truncates the approval tables.
"""

import os
import threading

import psycopg
import pytest
from store_contract import *  # noqa: F403

from securado.approvals.postgres import PostgresActionStore, PostgresApprovalStore, ensure_schema
from securado.common.errors import ValidationFailedError
from securado.contracts.approval import ApprovalStatus

DSN = os.environ.get("SECURADO_DATABASE_URL", "")
pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(not DSN, reason="SECURADO_DATABASE_URL not set"),
]


@pytest.fixture
def approvals():
    ensure_schema(DSN)
    with psycopg.connect(DSN) as conn:
        conn.execute("TRUNCATE approvals, actions")
    return PostgresApprovalStore(DSN)


@pytest.fixture
def actions(approvals):
    return PostgresActionStore(DSN)


def test_concurrent_approvers_apply_one_at_a_time(approvals, ctx, make_request, vote, clock):
    request = approvals.create(ctx, make_request(ctx, required=1))
    outcomes = []

    def approve(who):
        try:
            approvals.decide(ctx, request.id, vote(who))
            outcomes.append("ok")
        except ValidationFailedError:
            outcomes.append("refused")

    threads = [threading.Thread(target=approve, args=(f"lead-{i}",)) for i in range(5)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sorted(outcomes) == ["ok", "refused", "refused", "refused", "refused"]
    final = approvals.get(ctx, request.id)
    assert len(final.decisions) == 1
    assert final.status(clock.now()) is ApprovalStatus.APPROVED
