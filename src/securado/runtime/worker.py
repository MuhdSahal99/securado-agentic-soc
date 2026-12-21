"""Worker: leases runs from the DurableExecutor and drives each one.

Orchestrator runs (role ``orchestrator``) go to the Orchestrator; every other
run goes to the agent harness. The executor is the only retry owner: on a
retryable error the worker logs it and lets the lease expire, so the run is
leased again later and its attempts are counted (ADR-0001, ADR-0022).
"""

from dataclasses import dataclass

from securado.common.errors import SecuradoError
from securado.common.logging import run_logger
from securado.common.tenancy import ActorKind, TenantContext
from securado.contracts.base import Contract
from securado.contracts.run import RunState
from securado.executor.interface import DurableExecutor, Lease
from securado.harness.loop import AgentHarness
from securado.orchestrator.runner import Orchestrator, is_orchestration

DEFAULT_MAX_RUNS = 100
RUNS_PER_INCIDENT = 60
"""Worker drives to allow per incident when driving a batch of incidents.

One incident takes an orchestrator drive per workflow step plus one per agent
run: about 7 when the validator agrees at once, more when it sends the verdict
back or a run waits on an approval. DEFAULT_MAX_RUNS alone ran out after a
handful of incidents and left the rest half done (rp360 replay scored them as
abstain), so batch callers scale the cap with this.
"""


class WorkResult(Contract):
    run_id: str
    kind: str
    state: RunState
    reason: str


@dataclass(frozen=True)
class WorkerDeps:
    executor: DurableExecutor
    harness: AgentHarness
    orchestrator: Orchestrator


class Worker:
    def __init__(self, deps: WorkerDeps, worker_id: str) -> None:
        self._d = deps
        self._id = worker_id

    @property
    def worker_id(self) -> str:
        return self._id

    async def run_once(self) -> WorkResult | None:
        """Lease and drive one run. None when nothing is claimable."""
        lease = self._d.executor.acquire(self._id)
        return None if lease is None else await self.drive(lease)

    async def drive(self, lease: Lease) -> WorkResult | None:
        ctx = TenantContext(
            tenant_id=lease.tenant_id, actor_id=f"worker:{self._id}", actor_kind=ActorKind.SYSTEM
        )
        task = self._d.executor.get(ctx, lease.run_id).task
        kind = "orchestrator" if is_orchestration(task) else "agent"
        try:
            if kind == "orchestrator":
                done = await self._d.orchestrator.drive(lease)
                return WorkResult(
                    run_id=done.run_id, kind=kind, state=done.state, reason=done.reason
                )
            outcome = await self._d.harness.drive(lease)
            return WorkResult(
                run_id=outcome.run_id, kind=kind, state=outcome.state, reason=outcome.reason
            )
        except SecuradoError as exc:
            if not exc.retryable:
                raise
            run_logger(ctx, lease.run_id).warning(
                "worker.retry_later", worker_id=self._id, attempt=lease.attempt, code=exc.code
            )
            return None

    async def run_until_idle(self, max_runs: int = DEFAULT_MAX_RUNS) -> list[WorkResult]:
        """Drive runs until none is claimable (or ``max_runs``). For tests and local use."""
        done: list[WorkResult] = []
        for _ in range(max_runs):
            lease = self._d.executor.acquire(self._id)
            if lease is None:
                break
            result = await self.drive(lease)
            if result is not None:
                done.append(result)
        return done
