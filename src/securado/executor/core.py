"""Pure lease and fencing rules shared by every DurableExecutor implementation.

Storage adapters load a RunRecord, apply one of these functions, and write the
result back with a compare-and-swap on the fencing token. Keeping the rules
here means the in-memory and Postgres executors cannot drift apart.
"""

from datetime import datetime, timedelta

from securado.common.errors import FencingTokenRejectedError, TerminalError
from securado.contracts.run import Run, RunState
from securado.executor.interface import Lease, RunRecord

ATTEMPTS_EXHAUSTED = "retries exhausted after lease expiry"


class RunNotLeasableError(TerminalError):
    code = "run_not_leasable"


def claimable(record: RunRecord, now: datetime) -> bool:
    if record.run.state is RunState.QUEUED:
        return True
    expired = record.lease_expires_at is not None and record.lease_expires_at <= now
    return record.run.state is RunState.RUNNING and expired


def max_attempts(record: RunRecord) -> int:
    return record.task.budget.max_retries + 1


def claim(
    record: RunRecord, worker_id: str, now: datetime, lease_seconds: int
) -> tuple[RunRecord, Lease | None]:
    """Lease a claimable run. A run whose attempts are used up is failed instead."""
    if not claimable(record, now):
        raise RunNotLeasableError(f"run {record.run.id} is {record.run.state}")
    run = record.run
    if run.state is RunState.RUNNING:
        run = run.transition(RunState.QUEUED, at=now, reason="lease expired")
    if record.attempts >= max_attempts(record):
        failed = run.transition(RunState.FAILED, at=now, reason=ATTEMPTS_EXHAUSTED)
        return _released(record, failed), None
    run = run.transition(RunState.RUNNING, at=now, reason=f"leased by {worker_id}")
    expires = now + timedelta(seconds=lease_seconds)
    updated = record.model_copy(
        update={
            "run": run,
            "lease_owner": worker_id,
            "lease_expires_at": expires,
            "attempts": record.attempts + 1,
        }
    )
    lease = Lease(
        run_id=run.id,
        tenant_id=run.tenant_id,
        worker_id=worker_id,
        fencing_token=run.fencing_token,
        attempt=updated.attempts,
        expires_at=expires,
    )
    return updated, lease


def check_lease(record: RunRecord, lease: Lease, now: datetime) -> None:
    """Reject a stale token, a different owner, an expired lease or an ended run."""
    record.run.check_fencing(lease.fencing_token)
    expired = record.lease_expires_at is None or record.lease_expires_at <= now
    if record.lease_owner != lease.worker_id or expired:
        raise FencingTokenRejectedError(
            "lease lost", details={"run_id": record.run.id, "worker_id": lease.worker_id}
        )


def extend(record: RunRecord, lease: Lease, now: datetime, lease_seconds: int) -> RunRecord:
    check_lease(record, lease, now)
    return record.model_copy(update={"lease_expires_at": now + timedelta(seconds=lease_seconds)})


def renewed(lease: Lease, record: RunRecord) -> Lease:
    if record.lease_expires_at is None:
        raise RunNotLeasableError("run has no lease")
    return lease.model_copy(update={"expires_at": record.lease_expires_at})


def finish(
    record: RunRecord, lease: Lease, target: RunState, reason: str, now: datetime
) -> RunRecord:
    if target not in {RunState.SUCCEEDED, RunState.FAILED, RunState.WAITING_APPROVAL}:
        raise RunNotLeasableError(f"a worker cannot finish a run as {target}")
    check_lease(record, lease, now)
    return _released(record, record.run.transition(target, at=now, reason=reason))


def resume_waiting(record: RunRecord, now: datetime) -> RunRecord:
    run = record.run.transition(RunState.QUEUED, at=now, reason="approval decided")
    return record.model_copy(update={"run": run, "attempts": 0})


def cancel(record: RunRecord, reason: str, now: datetime) -> RunRecord:
    return _released(record, record.run.transition(RunState.CANCELLED, at=now, reason=reason))


def _released(record: RunRecord, run: Run) -> RunRecord:
    return record.model_copy(update={"run": run, "lease_owner": None, "lease_expires_at": None})
