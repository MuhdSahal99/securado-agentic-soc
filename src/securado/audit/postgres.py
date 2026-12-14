"""PostgreSQL audit sink. Append-only is enforced by triggers in the database.

Appends for one tenant are serialized with a transaction-scoped advisory lock,
and the (tenant_id, seq) primary key makes a forked chain impossible.
"""

from collections.abc import Sequence
from datetime import datetime

import psycopg
from psycopg.types.json import Jsonb
from pydantic import JsonValue

from securado.audit.writer import ChainAnchor, build_event
from securado.common.clock import Clock
from securado.common.ids import IdFactory
from securado.common.tenancy import TenantContext
from securado.contracts.audit import AuditEvent

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS audit_events (
    tenant_id  text     NOT NULL,
    seq        bigint   NOT NULL CHECK (seq >= 0),
    id         text     NOT NULL UNIQUE,
    hash       char(64) NOT NULL,
    prev_hash  char(64),
    event      jsonb    NOT NULL,
    PRIMARY KEY (tenant_id, seq)
);
CREATE OR REPLACE FUNCTION audit_events_append_only() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'audit_events is append-only';
END $$;
DROP TRIGGER IF EXISTS audit_events_no_change ON audit_events;
CREATE TRIGGER audit_events_no_change BEFORE UPDATE OR DELETE ON audit_events
    FOR EACH ROW EXECUTE FUNCTION audit_events_append_only();
DROP TRIGGER IF EXISTS audit_events_no_truncate ON audit_events;
CREATE TRIGGER audit_events_no_truncate BEFORE TRUNCATE ON audit_events
    FOR EACH STATEMENT EXECUTE FUNCTION audit_events_append_only();
CREATE TABLE IF NOT EXISTS audit_verifications (
    tenant_id   text        PRIMARY KEY,
    seq         bigint      NOT NULL CHECK (seq >= 0),
    hash        char(64)    NOT NULL,
    verified_at timestamptz NOT NULL
);
"""

_LAST_SQL = "SELECT event FROM audit_events WHERE tenant_id = %s ORDER BY seq DESC LIMIT 1"
_INSERT_SQL = (
    "INSERT INTO audit_events (tenant_id, seq, id, hash, prev_hash, event) "
    "VALUES (%s, %s, %s, %s, %s, %s)"
)
_READ_SQL = "SELECT event FROM audit_events WHERE tenant_id = %s ORDER BY seq"
_READ_FROM_SQL = "SELECT event FROM audit_events WHERE tenant_id = %s AND seq >= %s ORDER BY seq"
_TENANTS_SQL = "SELECT DISTINCT tenant_id FROM audit_events ORDER BY tenant_id"


def ensure_schema(dsn: str) -> None:
    with psycopg.connect(dsn) as conn:
        conn.execute(SCHEMA_SQL)


class PostgresAuditSink:
    def __init__(self, dsn: str, ids: IdFactory, clock: Clock) -> None:
        self._dsn = dsn
        self._ids = ids
        self._clock = clock

    def append(
        self,
        ctx: TenantContext,
        *,
        action: str,
        payload: JsonValue,
        run_id: str | None = None,
    ) -> AuditEvent:
        with psycopg.connect(self._dsn) as conn, conn.transaction():
            conn.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))", (ctx.tenant_id,))
            row = conn.execute(_LAST_SQL, (ctx.tenant_id,)).fetchone()
            previous = AuditEvent.model_validate(row[0]) if row else None
            event = build_event(
                ctx,
                self._ids,
                self._clock,
                previous=previous,
                action=action,
                payload=payload,
                run_id=run_id,
            )
            conn.execute(
                _INSERT_SQL,
                (
                    event.tenant_id,
                    event.seq,
                    event.id,
                    event.hash,
                    event.prev_hash,
                    Jsonb(event.model_dump(mode="json")),
                ),
            )
            return event

    def read(self, ctx: TenantContext) -> Sequence[AuditEvent]:
        with psycopg.connect(self._dsn) as conn:
            rows = conn.execute(_READ_SQL, (ctx.tenant_id,)).fetchall()
        return tuple(AuditEvent.model_validate(row[0]) for row in rows)

    def read_from(self, ctx: TenantContext, seq: int) -> Sequence[AuditEvent]:
        with psycopg.connect(self._dsn) as conn:
            rows = conn.execute(_READ_FROM_SQL, (ctx.tenant_id, seq)).fetchall()
        return tuple(AuditEvent.model_validate(row[0]) for row in rows)

    def tenants(self) -> Sequence[str]:
        with psycopg.connect(self._dsn) as conn:
            return tuple(str(row[0]) for row in conn.execute(_TENANTS_SQL).fetchall())


_ANCHOR_GET = "SELECT seq, hash FROM audit_verifications WHERE tenant_id = %s"
_ANCHOR_PUT = """
INSERT INTO audit_verifications (tenant_id, seq, hash, verified_at) VALUES (%s, %s, %s, %s)
ON CONFLICT (tenant_id) DO UPDATE
SET seq = EXCLUDED.seq, hash = EXCLUDED.hash, verified_at = EXCLUDED.verified_at
WHERE audit_verifications.seq <= EXCLUDED.seq
"""


class PostgresAnchorStore:
    """Where the verify job remembers the last accepted event per tenant (ADR-0029)."""

    def __init__(self, dsn: str) -> None:
        self._dsn = dsn

    def get(self, tenant_id: str) -> ChainAnchor | None:
        with psycopg.connect(self._dsn) as conn:
            row = conn.execute(_ANCHOR_GET, (tenant_id,)).fetchone()
        return None if row is None else ChainAnchor(int(row[0]), str(row[1]))

    def put(self, tenant_id: str, anchor: ChainAnchor, at: datetime) -> None:
        with psycopg.connect(self._dsn) as conn:
            conn.execute(_ANCHOR_PUT, (tenant_id, anchor.seq, anchor.hash, at))
