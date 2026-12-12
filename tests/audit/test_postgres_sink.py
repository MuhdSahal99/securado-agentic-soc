"""Integration tests: need a Postgres at SECURADO_DATABASE_URL (see `make dev`)."""

import os
import uuid
from datetime import UTC, datetime

import psycopg
import pytest

from securado.audit.postgres import PostgresAuditSink, ensure_schema
from securado.audit.writer import verify_chain
from securado.common.clock import FrozenClock
from securado.common.ids import UlidFactory
from securado.common.tenancy import ActorKind, TenantContext


def tenant(tenant_id: str, actor: str = "agent-triage") -> TenantContext:
    return TenantContext(tenant_id=tenant_id, actor_id=actor, actor_kind=ActorKind.AGENT)


DSN = os.environ.get("SECURADO_DATABASE_URL", "")
pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(not DSN, reason="SECURADO_DATABASE_URL not set"),
]


@pytest.fixture
def pg_sink():
    ensure_schema(DSN)
    return PostgresAuditSink(DSN, UlidFactory(), FrozenClock(datetime(2026, 1, 1, tzinfo=UTC)))


@pytest.fixture
def ctx():
    return tenant(f"it-{uuid.uuid4().hex[:12]}")


def test_round_trip_and_verify(pg_sink, ctx):
    for i in range(3):
        pg_sink.append(ctx, action="tool.call", payload={"i": i})
    events = pg_sink.read(ctx)
    assert [e.seq for e in events] == [0, 1, 2]
    assert verify_chain(events).ok


def test_tenants_isolated(pg_sink, ctx):
    other = tenant(f"it-{uuid.uuid4().hex[:12]}")
    pg_sink.append(ctx, action="run.created", payload=None)
    pg_sink.append(other, action="run.created", payload=None)
    assert [e.tenant_id for e in pg_sink.read(ctx)] == [ctx.tenant_id]


@pytest.mark.parametrize(
    "sql",
    [
        "UPDATE audit_events SET hash = repeat('0', 64) WHERE tenant_id = %s",
        "DELETE FROM audit_events WHERE tenant_id = %s",
    ],
)
def test_database_rejects_update_and_delete(pg_sink, ctx, sql):
    pg_sink.append(ctx, action="run.created", payload=None)
    with psycopg.connect(DSN) as conn, pytest.raises(psycopg.errors.RaiseException):
        conn.execute(sql, (ctx.tenant_id,))
    assert len(pg_sink.read(ctx)) == 1
