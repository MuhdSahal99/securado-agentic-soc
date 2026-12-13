"""Tenant isolation on the Postgres stores (integration).

Needs SECURADO_DATABASE_URL. Truncates run and approval tables: test
database only. Audit is append-only, so ids are random ULIDs.
"""

import os

import pytest
from isolation_suite import (
    HTTP_PROBES,
    SERVICE_PROBES,
    check_acme_untouched,
    check_empty_reads,
    check_http_lists,
    check_http_probe,
    check_service_probe,
)
from isolation_support import build_world

from securado.common.ids import UlidFactory
from securado.runtime.local import LocalOptions

DSN = os.environ.get("SECURADO_DATABASE_URL", "")
pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(not DSN, reason="SECURADO_DATABASE_URL not set"),
]
TABLES = ("runs", "run_checkpoints", "approvals", "actions", "audit_events")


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


@pytest.fixture(scope="module")
def world():
    return build_world(postgres_options, UlidFactory())


@pytest.mark.parametrize(
    ("method", "path", "kind", "body"),
    [p[1:] for p in HTTP_PROBES],
    ids=[p[0] for p in HTTP_PROBES],
)
def test_http_probe_looks_like_an_unknown_id(world, method, path, kind, body):
    check_http_probe(world, method, path, kind, body)
    check_acme_untouched(world)


def test_http_lists_show_nothing_of_acme(world):
    check_http_lists(world)


@pytest.mark.parametrize("name", SERVICE_PROBES)
def test_service_probe_is_not_found(world, name):
    check_service_probe(world, name)
    check_acme_untouched(world)


def test_reads_by_globex_are_empty(world):
    check_empty_reads(world)


def test_every_table_carries_a_required_tenant_id(world):
    import psycopg  # noqa: PLC0415

    sql = (
        "SELECT table_name, is_nullable FROM information_schema.columns "
        "WHERE table_schema = 'public' AND column_name = 'tenant_id' AND table_name = ANY(%s)"
    )
    with psycopg.connect(DSN) as conn:
        rows = dict(conn.execute(sql, (list(TABLES),)).fetchall())
    assert rows == dict.fromkeys(TABLES, "NO")
