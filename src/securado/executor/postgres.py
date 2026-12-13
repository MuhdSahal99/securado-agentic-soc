"""PostgreSQL DurableExecutor: runs and checkpoints with row locks and fencing.

Each operation is one transaction: lock the run row (``FOR UPDATE``), apply
the shared rules in ``executor.core``, write back with a compare-and-swap on
the fencing token. ``acquire`` uses ``FOR UPDATE SKIP LOCKED`` so many
workers can poll at once without leasing the same run twice. Time comes from
the injected Clock, so workers need synced clocks (NTP); lease lengths are
tens of seconds, far above normal skew.
"""

from collections.abc import Callable, Sequence
from datetime import datetime

import psycopg
from psycopg.types.json import Jsonb
from pydantic import JsonValue

from securado.common.clock import Clock
from securado.common.errors import FencingTokenRejectedError, NotFoundError
from securado.common.ids import IdFactory, IdPrefix
from securado.common.tenancy import TenantContext
from securado.contracts.run import Run, RunState
from securado.contracts.task import Task
from securado.executor import core
from securado.executor.interface import (
    DEFAULT_LEASE_SECONDS,
    Checkpoint,
    Lease,
    RunRecord,
    RunUsage,
)

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS runs (
    id               text        PRIMARY KEY,
    tenant_id        text        NOT NULL,
    idempotency_key  text        NOT NULL,
    state            text        NOT NULL,
    fencing_token    bigint      NOT NULL,
    lease_owner      text,
    lease_expires_at timestamptz,
    created_at       timestamptz NOT NULL,
    record           jsonb       NOT NULL,
    UNIQUE (tenant_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS runs_claimable ON runs (created_at, id)
    WHERE state IN ('queued', 'running');
CREATE TABLE IF NOT EXISTS run_checkpoints (
    run_id        text   NOT NULL REFERENCES runs (id),
    seq           bigint NOT NULL CHECK (seq >= 0),
    tenant_id     text   NOT NULL,
    id            text   NOT NULL UNIQUE,
    fencing_token bigint NOT NULL,
    checkpoint    jsonb  NOT NULL,
    PRIMARY KEY (run_id, seq)
);
"""

_INSERT_RUN = """
INSERT INTO runs (id, tenant_id, idempotency_key, state, fencing_token,
                  lease_owner, lease_expires_at, created_at, record)
VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
ON CONFLICT (tenant_id, idempotency_key) DO NOTHING
"""
_BY_KEY = "SELECT record FROM runs WHERE tenant_id = %s AND idempotency_key = %s"
_LOCK_ONE = "SELECT record FROM runs WHERE id = %s AND tenant_id = %s FOR UPDATE"
_READ_ONE = "SELECT record FROM runs WHERE id = %s AND tenant_id = %s"
_COUNT_ACTIVE = (
    "SELECT count(*) FROM runs WHERE tenant_id = %s "
    "AND state NOT IN ('succeeded', 'failed', 'cancelled', 'superseded')"
)
_NEXT_CLAIMABLE = """
SELECT record FROM runs
WHERE state = 'queued' OR (state = 'running' AND lease_expires_at <= %s)
ORDER BY created_at, id
LIMIT 1
FOR UPDATE SKIP LOCKED
"""
_UPDATE_RUN = """
UPDATE runs SET state = %s, fencing_token = %s, lease_owner = %s,
                lease_expires_at = %s, record = %s
WHERE id = %s AND tenant_id = %s AND fencing_token = %s
"""
_INSERT_CHECKPOINT = """
INSERT INTO run_checkpoints (run_id, seq, tenant_id, id, fencing_token, checkpoint)
VALUES (%s, %s, %s, %s, %s, %s)
"""
_LATEST_CHECKPOINT = """
SELECT checkpoint FROM run_checkpoints WHERE run_id = %s AND tenant_id = %s
ORDER BY seq DESC LIMIT 1
"""
_MAX_FAILED_PER_ACQUIRE = 20


def ensure_schema(dsn: str) -> None:
    with psycopg.connect(dsn) as conn:
        conn.execute(SCHEMA_SQL)


def _write(conn: psycopg.Connection, before: RunRecord, after: RunRecord) -> None:
    run = after.run
    cursor = conn.execute(
        _UPDATE_RUN,
        (
            run.state.value,
            run.fencing_token,
            after.lease_owner,
            after.lease_expires_at,
            Jsonb(after.model_dump(mode="json")),
            run.id,
            run.tenant_id,
            before.run.fencing_token,
        ),
    )
    if cursor.rowcount != 1:
        raise FencingTokenRejectedError("concurrent update lost", details={"run_id": run.id})


def _read(conn: psycopg.Connection, tenant_id: str, run_id: str) -> RunRecord:
    row = conn.execute(_READ_ONE, (run_id, tenant_id)).fetchone()
    if row is None:
        raise NotFoundError("run not found", details={"run_id": run_id})
    return RunRecord.model_validate(row[0])


def _wake_parent(
    conn: psycopg.Connection, before: RunRecord, after: RunRecord, now: datetime
) -> None:
    """In the child's transaction: a child that just ended requeues a waiting parent."""
    parent_id = after.task.parent_run_id
    if parent_id is None or before.run.is_terminal or not after.run.is_terminal:
        return
    row = conn.execute(_LOCK_ONE, (parent_id, after.run.tenant_id)).fetchone()
    if row is None:
        return
    parent = RunRecord.model_validate(row[0])
    woken = core.wake_parent(parent, after, now)
    if woken is not None:
        _write(conn, parent, woken)


class PostgresExecutor:
    def __init__(self, dsn: str, ids: IdFactory, clock: Clock) -> None:
        self._dsn = dsn
        self._ids = ids
        self._clock = clock

    def submit(self, ctx: TenantContext, task: Task) -> Run:
        ctx.require_tenant(task.tenant_id)
        run = Run.new(ctx, self._ids, self._clock, task_id=task.id)
        record = RunRecord(run=run, task=task)
        with psycopg.connect(self._dsn) as conn, conn.transaction():
            conn.execute(
                _INSERT_RUN,
                (
                    run.id,
                    run.tenant_id,
                    task.idempotency_key,
                    run.state.value,
                    run.fencing_token,
                    None,
                    None,
                    run.created_at,
                    Jsonb(record.model_dump(mode="json")),
                ),
            )
            row = conn.execute(_BY_KEY, (task.tenant_id, task.idempotency_key)).fetchone()
        if row is None:
            raise NotFoundError("run vanished after submit")
        return RunRecord.model_validate(row[0]).run

    def acquire(self, worker_id: str, lease_seconds: int = DEFAULT_LEASE_SECONDS) -> Lease | None:
        for _ in range(_MAX_FAILED_PER_ACQUIRE):
            now = self._clock.now()
            with psycopg.connect(self._dsn) as conn, conn.transaction():
                row = conn.execute(_NEXT_CLAIMABLE, (now,)).fetchone()
                if row is None:
                    return None
                record = RunRecord.model_validate(row[0])
                updated, lease = core.claim(record, worker_id, now, lease_seconds)
                _write(conn, record, updated)
                _wake_parent(conn, record, updated, now)
            if lease is not None:
                return lease
        return None

    def acquire_run(
        self,
        ctx: TenantContext,
        run_id: str,
        worker_id: str,
        lease_seconds: int = DEFAULT_LEASE_SECONDS,
    ) -> Lease | None:
        now = self._clock.now()
        with psycopg.connect(self._dsn) as conn, conn.transaction():
            record = self._lock(conn, ctx.tenant_id, run_id)
            updated, lease = core.claim(record, worker_id, now, lease_seconds)
            _write(conn, record, updated)
            _wake_parent(conn, record, updated, now)
        return lease

    def heartbeat(self, lease: Lease, lease_seconds: int = DEFAULT_LEASE_SECONDS) -> Lease:
        now = self._clock.now()
        record = self._update(
            lease.tenant_id, lease.run_id, lambda r: core.extend(r, lease, now, lease_seconds)
        )
        return core.renewed(lease, record)

    def save_checkpoint(
        self, lease: Lease, payload: dict[str, JsonValue], usage: RunUsage
    ) -> Checkpoint:
        now = self._clock.now()
        with psycopg.connect(self._dsn) as conn, conn.transaction():
            record = self._lock(conn, lease.tenant_id, lease.run_id)
            core.check_lease(record, lease, now)
            checkpoint = Checkpoint(
                id=self._ids.new(IdPrefix.CHECKPOINT),
                run_id=lease.run_id,
                tenant_id=lease.tenant_id,
                seq=record.checkpoint_seq + 1,
                fencing_token=lease.fencing_token,
                payload=payload,
                created_at=now,
            )
            conn.execute(
                _INSERT_CHECKPOINT,
                (
                    checkpoint.run_id,
                    checkpoint.seq,
                    checkpoint.tenant_id,
                    checkpoint.id,
                    checkpoint.fencing_token,
                    Jsonb(checkpoint.model_dump(mode="json")),
                ),
            )
            run = record.run.evolve(
                checkpoint_id=checkpoint.id,
                steps=usage.steps,
                tokens=usage.tokens,
                cost_usd=usage.cost_usd,
                updated_at=now,
            )
            updated = record.model_copy(update={"run": run, "checkpoint_seq": checkpoint.seq})
            _write(conn, record, updated)
        return checkpoint

    def latest_checkpoint(self, ctx: TenantContext, run_id: str) -> Checkpoint | None:
        with psycopg.connect(self._dsn) as conn:
            if conn.execute(_READ_ONE, (run_id, ctx.tenant_id)).fetchone() is None:
                raise NotFoundError("run not found", details={"run_id": run_id})
            row = conn.execute(_LATEST_CHECKPOINT, (run_id, ctx.tenant_id)).fetchone()
        return None if row is None else Checkpoint.model_validate(row[0])

    def finish(self, lease: Lease, target: RunState, reason: str) -> Run:
        now = self._clock.now()
        return self._update(
            lease.tenant_id, lease.run_id, lambda r: core.finish(r, lease, target, reason, now)
        ).run

    def wait_for_children(self, lease: Lease, child_run_ids: Sequence[str], reason: str) -> Run:
        """Lock order: parent row, then plain reads of the children. A child that
        ends concurrently either commits first (we see it and don't park) or
        waits for the parent lock and then wakes the parked parent."""
        now = self._clock.now()
        with psycopg.connect(self._dsn) as conn, conn.transaction():
            record = self._lock(conn, lease.tenant_id, lease.run_id)
            children = [_read(conn, lease.tenant_id, c) for c in child_run_ids]
            updated = core.wait_for_children(record, lease, children, reason, now)
            if updated is not record:
                _write(conn, record, updated)
        return updated.run

    def resume_waiting(self, ctx: TenantContext, run_id: str) -> Run:
        now = self._clock.now()
        return self._update(ctx.tenant_id, run_id, lambda r: core.resume_waiting(r, now)).run

    def cancel(self, ctx: TenantContext, run_id: str, reason: str) -> Run:
        now = self._clock.now()
        return self._update(ctx.tenant_id, run_id, lambda r: core.cancel(r, reason, now)).run

    def get(self, ctx: TenantContext, run_id: str) -> RunRecord:
        with psycopg.connect(self._dsn) as conn:
            row = conn.execute(_READ_ONE, (run_id, ctx.tenant_id)).fetchone()
        if row is None:
            raise NotFoundError("run not found", details={"run_id": run_id})
        return RunRecord.model_validate(row[0])

    def count_active(self, ctx: TenantContext) -> int:
        with psycopg.connect(self._dsn) as conn:
            row = conn.execute(_COUNT_ACTIVE, (ctx.tenant_id,)).fetchone()
        return 0 if row is None else int(row[0])

    @staticmethod
    def _lock(conn: psycopg.Connection, tenant_id: str, run_id: str) -> RunRecord:
        row = conn.execute(_LOCK_ONE, (run_id, tenant_id)).fetchone()
        if row is None:
            raise NotFoundError("run not found", details={"run_id": run_id})
        return RunRecord.model_validate(row[0])

    def _update(
        self, tenant_id: str, run_id: str, change: Callable[[RunRecord], RunRecord]
    ) -> RunRecord:
        with psycopg.connect(self._dsn) as conn, conn.transaction():
            record = self._lock(conn, tenant_id, run_id)
            updated = change(record)
            _write(conn, record, updated)
            _wake_parent(conn, record, updated, self._clock.now())
        return updated
