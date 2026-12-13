"""PostgreSQL approval and action stores. One transaction per call; decisions
and action updates lock the row (``FOR UPDATE``) so concurrent approvers
are applied one at a time against the contract's rules."""

from datetime import datetime

import psycopg
from psycopg.types.json import Jsonb

from securado.approvals.interface import apply_decision, check_progression
from securado.common.errors import NotFoundError
from securado.common.tenancy import TenantContext
from securado.contracts.action import ActionRecord
from securado.contracts.approval import ApprovalRequest, ApproverDecision

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS approvals (
    id            text        PRIMARY KEY,
    tenant_id     text        NOT NULL,
    run_id        text        NOT NULL,
    action_id     text        NOT NULL,
    decided       text        NOT NULL,
    expires_at    timestamptz NOT NULL,
    handled_at    timestamptz,
    created_at    timestamptz NOT NULL,
    record        jsonb       NOT NULL,
    UNIQUE (tenant_id, action_id)
);
CREATE INDEX IF NOT EXISTS approvals_due ON approvals (created_at) WHERE handled_at IS NULL;
CREATE TABLE IF NOT EXISTS actions (
    id              text        PRIMARY KEY,
    tenant_id       text        NOT NULL,
    run_id          text        NOT NULL,
    idempotency_key text        NOT NULL,
    created_at      timestamptz NOT NULL,
    record          jsonb       NOT NULL,
    UNIQUE (tenant_id, idempotency_key)
);
"""

_INSERT_APPROVAL = """
INSERT INTO approvals (id, tenant_id, run_id, action_id, decided, expires_at, created_at, record)
VALUES (%s, %s, %s, %s, %s, %s, %s, %s) ON CONFLICT (tenant_id, action_id) DO NOTHING
"""
_APPROVAL_BY_ACTION = "SELECT record FROM approvals WHERE tenant_id = %s AND action_id = %s"
_APPROVAL = "SELECT record FROM approvals WHERE id = %s AND tenant_id = %s"
_LOCK_APPROVAL = _APPROVAL + " FOR UPDATE"
_UPDATE_APPROVAL = "UPDATE approvals SET decided = %s, record = %s WHERE id = %s AND tenant_id = %s"
_OPEN = """
SELECT record FROM approvals WHERE tenant_id = %s AND decided = 'pending' AND expires_at > %s
ORDER BY created_at, id
"""
_FOR_RUN = (
    "SELECT record FROM approvals WHERE tenant_id = %s AND run_id = %s ORDER BY created_at, id"
)
_DUE = """
SELECT record FROM approvals
WHERE handled_at IS NULL AND (decided <> 'pending' OR expires_at <= %s)
ORDER BY created_at, id LIMIT %s
"""
_HANDLED = "UPDATE approvals SET handled_at = %s WHERE id = %s AND tenant_id = %s"

_INSERT_ACTION = """
INSERT INTO actions (id, tenant_id, run_id, idempotency_key, created_at, record)
VALUES (%s, %s, %s, %s, %s, %s) ON CONFLICT (tenant_id, idempotency_key) DO NOTHING
"""
_ACTION_BY_KEY = "SELECT record FROM actions WHERE tenant_id = %s AND idempotency_key = %s"
_ACTION = "SELECT record FROM actions WHERE id = %s AND tenant_id = %s"
_UPDATE_ACTION = "UPDATE actions SET record = %s WHERE id = %s AND tenant_id = %s"
_ACTIONS_FOR_RUN = (
    "SELECT record FROM actions WHERE tenant_id = %s AND run_id = %s ORDER BY created_at, id"
)


def ensure_schema(dsn: str) -> None:
    with psycopg.connect(dsn) as conn:
        conn.execute(SCHEMA_SQL)


def _decided(request: ApprovalRequest) -> str:
    """Status from votes alone (at creation time nothing has expired)."""
    return request.status(request.created_at).value


class PostgresApprovalStore:
    def __init__(self, dsn: str) -> None:
        self._dsn = dsn

    def create(self, ctx: TenantContext, request: ApprovalRequest) -> ApprovalRequest:
        ctx.require_tenant(request.tenant_id)
        r = request
        with psycopg.connect(self._dsn) as conn, conn.transaction():
            conn.execute(
                _INSERT_APPROVAL,
                (
                    r.id,
                    r.tenant_id,
                    r.run_id,
                    r.action_id,
                    _decided(r),
                    r.expires_at,
                    r.created_at,
                    Jsonb(r.model_dump(mode="json")),
                ),
            )
            row = conn.execute(_APPROVAL_BY_ACTION, (r.tenant_id, r.action_id)).fetchone()
        if row is None:
            raise NotFoundError("approval vanished after create")
        return ApprovalRequest.model_validate(row[0])

    def get(self, ctx: TenantContext, approval_id: str) -> ApprovalRequest:
        with psycopg.connect(self._dsn) as conn:
            row = conn.execute(_APPROVAL, (approval_id, ctx.tenant_id)).fetchone()
        if row is None:
            raise NotFoundError("approval not found", details={"approval_id": approval_id})
        return ApprovalRequest.model_validate(row[0])

    def decide(
        self, ctx: TenantContext, approval_id: str, decision: ApproverDecision
    ) -> ApprovalRequest:
        with psycopg.connect(self._dsn) as conn, conn.transaction():
            row = conn.execute(_LOCK_APPROVAL, (approval_id, ctx.tenant_id)).fetchone()
            if row is None:
                raise NotFoundError("approval not found", details={"approval_id": approval_id})
            updated = apply_decision(ApprovalRequest.model_validate(row[0]), decision)
            conn.execute(
                _UPDATE_APPROVAL,
                (
                    _decided(updated),
                    Jsonb(updated.model_dump(mode="json")),
                    approval_id,
                    ctx.tenant_id,
                ),
            )
        return updated

    def _many(self, sql: str, params: tuple[object, ...]) -> list[ApprovalRequest]:
        with psycopg.connect(self._dsn) as conn:
            rows = conn.execute(sql, params).fetchall()
        return [ApprovalRequest.model_validate(row[0]) for row in rows]

    def list_open(self, ctx: TenantContext, now: datetime) -> list[ApprovalRequest]:
        return self._many(_OPEN, (ctx.tenant_id, now))

    def for_run(self, ctx: TenantContext, run_id: str) -> list[ApprovalRequest]:
        return self._many(_FOR_RUN, (ctx.tenant_id, run_id))

    def due(self, now: datetime, limit: int = 100) -> list[ApprovalRequest]:
        return self._many(_DUE, (now, limit))

    def mark_handled(self, ctx: TenantContext, approval_id: str, at: datetime) -> None:
        with psycopg.connect(self._dsn) as conn:
            cursor = conn.execute(_HANDLED, (at, approval_id, ctx.tenant_id))
        if cursor.rowcount != 1:
            raise NotFoundError("approval not found", details={"approval_id": approval_id})


class PostgresActionStore:
    def __init__(self, dsn: str) -> None:
        self._dsn = dsn

    def record(self, ctx: TenantContext, action: ActionRecord) -> ActionRecord:
        ctx.require_tenant(action.tenant_id)
        a = action
        with psycopg.connect(self._dsn) as conn, conn.transaction():
            conn.execute(
                _INSERT_ACTION,
                (
                    a.id,
                    a.tenant_id,
                    a.run_id,
                    a.idempotency_key,
                    a.created_at,
                    Jsonb(a.model_dump(mode="json")),
                ),
            )
            row = conn.execute(_ACTION_BY_KEY, (a.tenant_id, a.idempotency_key)).fetchone()
        if row is None:
            raise NotFoundError("action vanished after record")
        return ActionRecord.model_validate(row[0])

    def get(self, ctx: TenantContext, action_id: str) -> ActionRecord:
        with psycopg.connect(self._dsn) as conn:
            row = conn.execute(_ACTION, (action_id, ctx.tenant_id)).fetchone()
        if row is None:
            raise NotFoundError("action not found", details={"action_id": action_id})
        return ActionRecord.model_validate(row[0])

    def update(self, ctx: TenantContext, action: ActionRecord) -> ActionRecord:
        ctx.require_tenant(action.tenant_id)
        with psycopg.connect(self._dsn) as conn, conn.transaction():
            row = conn.execute(_ACTION + " FOR UPDATE", (action.id, ctx.tenant_id)).fetchone()
            if row is None:
                raise NotFoundError("action not found", details={"action_id": action.id})
            check_progression(ActionRecord.model_validate(row[0]), action)
            conn.execute(
                _UPDATE_ACTION,
                (Jsonb(action.model_dump(mode="json")), action.id, ctx.tenant_id),
            )
        return action

    def for_run(self, ctx: TenantContext, run_id: str) -> list[ActionRecord]:
        with psycopg.connect(self._dsn) as conn:
            rows = conn.execute(_ACTIONS_FOR_RUN, (ctx.tenant_id, run_id)).fetchall()
        return [ActionRecord.model_validate(row[0]) for row in rows]
