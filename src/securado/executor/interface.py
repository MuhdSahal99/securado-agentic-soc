"""DurableExecutor: the one owner of run lifecycle, leases and retries.

A worker ``acquire``s a lease on a queued run (or on a running run whose lease
expired, which is how a crashed worker's run is recovered). Every write
presents the lease; the executor checks the run's fencing token, the lease
owner and the lease expiry, so a cancelled, superseded or timed-out worker
cannot write. Checkpoints are opaque JSON payloads, so a LangGraph or Temporal
adapter can sit behind the same interface later (ADR-0005).
"""

from collections.abc import Sequence
from decimal import Decimal
from typing import Protocol

from pydantic import Field, JsonValue

from securado.common.tenancy import TenantContext
from securado.contracts.base import CheckpointId, Contract, RunId, UtcDatetime
from securado.contracts.run import Run, RunState
from securado.contracts.task import Task

DEFAULT_LEASE_SECONDS = 60


class Lease(Contract):
    run_id: RunId
    tenant_id: str
    worker_id: str = Field(min_length=1, max_length=200)
    fencing_token: int = Field(ge=0)
    attempt: int = Field(ge=1)
    expires_at: UtcDatetime


class Checkpoint(Contract):
    id: CheckpointId
    run_id: RunId
    tenant_id: str
    seq: int = Field(ge=0)
    fencing_token: int = Field(ge=0)
    payload: dict[str, JsonValue]
    created_at: UtcDatetime


class RunUsage(Contract):
    """Absolute totals (not deltas), so a repeated save is harmless."""

    steps: int = Field(default=0, ge=0)
    tokens: int = Field(default=0, ge=0)
    cost_usd: Decimal = Field(default=Decimal(0), ge=0)


class RunRecord(Contract):
    """Everything the executor stores about one run."""

    run: Run
    task: Task
    lease_owner: str | None = None
    lease_expires_at: UtcDatetime | None = None
    attempts: int = Field(default=0, ge=0)
    checkpoint_seq: int = Field(default=-1, ge=-1)


class DurableExecutor(Protocol):
    def submit(self, ctx: TenantContext, task: Task) -> Run:
        """Create a queued run for ``task``; idempotent on the task's idempotency_key."""
        ...

    def acquire(self, worker_id: str, lease_seconds: int = DEFAULT_LEASE_SECONDS) -> Lease | None:
        """Lease the oldest claimable run, or None. Fails runs out of attempts."""
        ...

    def acquire_run(
        self,
        ctx: TenantContext,
        run_id: str,
        worker_id: str,
        lease_seconds: int = DEFAULT_LEASE_SECONDS,
    ) -> Lease | None:
        """Lease one specific claimable run (e.g. for an MCP session), or None if
        its attempts are used up. Not claimable -> RunNotLeasableError."""
        ...

    def heartbeat(self, lease: Lease, lease_seconds: int = DEFAULT_LEASE_SECONDS) -> Lease: ...

    def save_checkpoint(
        self, lease: Lease, payload: dict[str, JsonValue], usage: RunUsage
    ) -> Checkpoint: ...

    def latest_checkpoint(self, ctx: TenantContext, run_id: str) -> Checkpoint | None: ...

    def finish(self, lease: Lease, target: RunState, reason: str) -> Run:
        """Move a leased run to SUCCEEDED, FAILED or WAITING_APPROVAL and release it."""
        ...

    def wait_for_children(self, lease: Lease, child_run_ids: Sequence[str], reason: str) -> Run:
        """Park the leased parent until one of these children ends (lease released).

        If one has already ended, nothing changes and the run stays RUNNING
        under the same lease. A child that ends wakes a waiting parent.
        """
        ...

    def resume_waiting(self, ctx: TenantContext, run_id: str) -> Run:
        """Put a WAITING_APPROVAL run back to work once its approval is decided."""
        ...

    def cancel(self, ctx: TenantContext, run_id: str, reason: str) -> Run:
        """Human override. Bumps the fencing token, so the worker loses authority."""
        ...

    def get(self, ctx: TenantContext, run_id: str) -> RunRecord: ...

    def count_active(self, ctx: TenantContext) -> int:
        """Runs of ``ctx``'s tenant that are not terminal (for quotas)."""
        ...
