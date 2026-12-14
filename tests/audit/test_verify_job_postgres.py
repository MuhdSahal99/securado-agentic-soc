"""Audit verify job on Postgres: tampering via a disabled trigger is caught (integration)."""

import os
import uuid
from datetime import UTC, datetime

import psycopg
import pytest

from securado.audit.postgres import PostgresAnchorStore, PostgresAuditSink, ensure_schema
from securado.audit.verify_job import ChainVerifier, LogAlertSink, VerifyDeps
from securado.common.clock import FrozenClock
from securado.common.ids import UlidFactory
from securado.common.tenancy import ActorKind, TenantContext

DSN = os.environ.get("SECURADO_DATABASE_URL", "")
pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(not DSN, reason="SECURADO_DATABASE_URL not set"),
]


def test_verify_job_catches_a_database_edit():
    ensure_schema(DSN)
    clock = FrozenClock(datetime(2026, 1, 1, tzinfo=UTC))
    sink = PostgresAuditSink(DSN, UlidFactory(), clock)
    ctx = TenantContext(
        tenant_id=f"vj-{uuid.uuid4().hex[:12]}", actor_id="agent", actor_kind=ActorKind.AGENT
    )
    for i in range(3):
        sink.append(ctx, action="tool.call", payload={"i": i})
    alerts = LogAlertSink()
    verifier = ChainVerifier(VerifyDeps(sink, PostgresAnchorStore(DSN), alerts, clock))
    assert verifier.verify_tenant(ctx.tenant_id).ok
    sink.append(ctx, action="tool.call", payload={"i": 3})

    # Someone with table-owner rights switches the guard off and edits a row.
    with psycopg.connect(DSN) as conn, conn.transaction():
        conn.execute("ALTER TABLE audit_events DISABLE TRIGGER audit_events_no_change")
        conn.execute(
            "UPDATE audit_events SET event = jsonb_set(event, '{action}', '\"run.finished\"') "
            "WHERE tenant_id = %s AND seq = 3",
            (ctx.tenant_id,),
        )
        conn.execute("ALTER TABLE audit_events ENABLE TRIGGER audit_events_no_change")

    result = verifier.verify_tenant(ctx.tenant_id)
    assert (result.ok, result.broken_at) == (False, 3)
    assert alerts.raised == [(ctx.tenant_id, 3, "hash does not match event contents")]
    assert ctx.tenant_id in sink.tenants()
