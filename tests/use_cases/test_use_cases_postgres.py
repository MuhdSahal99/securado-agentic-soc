"""Use cases 1 and 2 on Postgres: executor, audit sink and approval stores (integration).

Needs SECURADO_DATABASE_URL. Truncates the run and approval tables: test
database only. The audit table is append-only, so these runs use random ids
and verify the tenant's whole chain.
"""

import os

import pytest
from use_case_suite import check_outcome, run_use_case

from securado.common.ids import UlidFactory
from securado.runtime.local import LocalOptions

DSN = os.environ.get("SECURADO_DATABASE_URL", "")
pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(not DSN, reason="SECURADO_DATABASE_URL not set"),
]


def postgres_options(ids, clock):
    import psycopg  # noqa: PLC0415 - optional dependency (db extra)

    from securado.approvals import postgres as approvals_pg  # noqa: PLC0415
    from securado.audit import postgres as audit_pg  # noqa: PLC0415
    from securado.executor import postgres as executor_pg  # noqa: PLC0415

    for module in (executor_pg, audit_pg, approvals_pg):
        module.ensure_schema(DSN)
    with psycopg.connect(DSN) as conn:
        conn.execute("TRUNCATE run_checkpoints, runs, approvals, actions")
    return LocalOptions(
        executor=executor_pg.PostgresExecutor(DSN, ids, clock),
        audit=audit_pg.PostgresAuditSink(DSN, ids, clock),
        approval_store=approvals_pg.PostgresApprovalStore(DSN),
        action_store=approvals_pg.PostgresActionStore(DSN),
    )


@pytest.mark.parametrize("name", ["impossible_travel", "malware_on_host"])
def test_use_case_end_to_end_on_postgres(name):
    check_outcome(run_use_case(name, postgres_options, UlidFactory()))
