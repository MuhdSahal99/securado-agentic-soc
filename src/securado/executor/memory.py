"""In-memory DurableExecutor for unit tests and local dev. Same rules as Postgres."""

import threading
from collections.abc import Callable, Sequence
from datetime import datetime

from pydantic import JsonValue

from securado.common.clock import Clock
from securado.common.errors import NotFoundError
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


class InMemoryExecutor:
    def __init__(self, ids: IdFactory, clock: Clock) -> None:
        self._ids = ids
        self._clock = clock
        self._records: dict[str, RunRecord] = {}
        self._keys: dict[tuple[str, str], str] = {}
        self._checkpoints: dict[str, list[Checkpoint]] = {}
        self._lock = threading.Lock()

    def submit(self, ctx: TenantContext, task: Task) -> Run:
        ctx.require_tenant(task.tenant_id)
        with self._lock:
            existing = self._keys.get((task.tenant_id, task.idempotency_key))
            if existing is not None:
                return self._records[existing].run
            run = Run.new(ctx, self._ids, self._clock, task_id=task.id)
            self._records[run.id] = RunRecord(run=run, task=task)
            self._keys[(task.tenant_id, task.idempotency_key)] = run.id
            return run

    def acquire(self, worker_id: str, lease_seconds: int = DEFAULT_LEASE_SECONDS) -> Lease | None:
        now = self._clock.now()
        with self._lock:
            candidates = sorted(
                (r for r in self._records.values() if core.claimable(r, now)),
                key=lambda r: (r.run.created_at, r.run.id),
            )
            for record in candidates:
                updated, lease = core.claim(record, worker_id, now, lease_seconds)
                self._store(updated, now)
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
        with self._lock:
            record = self._record(ctx.tenant_id, run_id)
            updated, lease = core.claim(record, worker_id, now, lease_seconds)
            self._store(updated, now)
            return lease

    def heartbeat(self, lease: Lease, lease_seconds: int = DEFAULT_LEASE_SECONDS) -> Lease:
        now = self._clock.now()
        record = self._update_leased(lease, lambda r: core.extend(r, lease, now, lease_seconds))
        return core.renewed(lease, record)

    def save_checkpoint(
        self, lease: Lease, payload: dict[str, JsonValue], usage: RunUsage
    ) -> Checkpoint:
        now = self._clock.now()
        with self._lock:
            record = self._record(lease.tenant_id, lease.run_id)
            core.check_lease(record, lease, now)
            seq = record.checkpoint_seq + 1
            checkpoint = Checkpoint(
                id=self._ids.new(IdPrefix.CHECKPOINT),
                run_id=lease.run_id,
                tenant_id=lease.tenant_id,
                seq=seq,
                fencing_token=lease.fencing_token,
                payload=payload,
                created_at=now,
            )
            run = record.run.evolve(
                checkpoint_id=checkpoint.id,
                steps=usage.steps,
                tokens=usage.tokens,
                cost_usd=usage.cost_usd,
                updated_at=now,
            )
            self._records[lease.run_id] = record.model_copy(
                update={"run": run, "checkpoint_seq": seq}
            )
            self._checkpoints.setdefault(lease.run_id, []).append(checkpoint)
            return checkpoint

    def latest_checkpoint(self, ctx: TenantContext, run_id: str) -> Checkpoint | None:
        with self._lock:
            self._record(ctx.tenant_id, run_id)
            history = self._checkpoints.get(run_id, [])
            return history[-1] if history else None

    def finish(self, lease: Lease, target: RunState, reason: str) -> Run:
        now = self._clock.now()
        return self._update_leased(lease, lambda r: core.finish(r, lease, target, reason, now)).run

    def wait_for_children(self, lease: Lease, child_run_ids: Sequence[str], reason: str) -> Run:
        now = self._clock.now()
        with self._lock:
            record = self._record(lease.tenant_id, lease.run_id)
            children = [self._record(lease.tenant_id, c) for c in child_run_ids]
            updated = core.wait_for_children(record, lease, children, reason, now)
            self._records[lease.run_id] = updated
            return updated.run

    def resume_waiting(self, ctx: TenantContext, run_id: str) -> Run:
        now = self._clock.now()
        return self._update(ctx.tenant_id, run_id, lambda r: core.resume_waiting(r, now)).run

    def cancel(self, ctx: TenantContext, run_id: str, reason: str) -> Run:
        now = self._clock.now()
        return self._update(ctx.tenant_id, run_id, lambda r: core.cancel(r, reason, now)).run

    def get(self, ctx: TenantContext, run_id: str) -> RunRecord:
        with self._lock:
            return self._record(ctx.tenant_id, run_id)

    def count_active(self, ctx: TenantContext) -> int:
        with self._lock:
            return sum(
                1
                for r in self._records.values()
                if r.run.tenant_id == ctx.tenant_id and not r.run.is_terminal
            )

    def _record(self, tenant_id: str, run_id: str) -> RunRecord:
        record = self._records.get(run_id)
        if record is None or record.run.tenant_id != tenant_id:
            raise NotFoundError("run not found", details={"run_id": run_id})
        return record

    def _update(
        self, tenant_id: str, run_id: str, change: Callable[[RunRecord], RunRecord]
    ) -> RunRecord:
        with self._lock:
            updated = change(self._record(tenant_id, run_id))
            self._store(updated, self._clock.now())
            return updated

    def _store(self, updated: RunRecord, now: datetime) -> None:
        """Write a record; a child that just ended wakes its waiting parent."""
        self._records[updated.run.id] = updated
        parent_id = updated.task.parent_run_id
        parent = self._records.get(parent_id) if parent_id else None
        if parent is not None and parent.run.tenant_id == updated.run.tenant_id:
            woken = core.wake_parent(parent, updated, now)
            if woken is not None:
                self._records[parent.run.id] = woken

    def _update_leased(self, lease: Lease, change: Callable[[RunRecord], RunRecord]) -> RunRecord:
        return self._update(lease.tenant_id, lease.run_id, change)
