"""Drill: a worker dies mid-investigation (rule 8, spec section 12).

Another worker picks the run up from its last checkpoint once the lease
expires. The outcome is the same as a clean run, the approved response runs
exactly once, and the dead worker's authority is gone.
"""

import pytest
from drill_support import CrashingBackend, Drive, FaultyLLM
from use_case_suite import RISKPULSE, check_outcome, run_use_case

from securado.common.errors import FencingTokenRejectedError
from securado.runtime.local import LocalOptions

USE_CASES = ["impossible_travel", "malware_on_host"]


def model_calls(name: str) -> int:
    """How many model calls a clean run of the use case makes."""
    seen: list[FaultyLLM] = []

    def wrap(client):
        seen.append(FaultyLLM(client))
        return seen[0]

    run_use_case(name, wrap_client=wrap)
    return seen[0].calls


# Every model call of both use cases is a crash point.
CRASH_POINTS = [(name, at) for name in USE_CASES for at in range(1, model_calls(name) + 1)]


@pytest.mark.parametrize(("name", "crash_at"), CRASH_POINTS)
def test_crash_at_any_model_call_converges_to_the_same_outcome(name, crash_at):
    faulty: list[FaultyLLM] = []

    def wrap(client):
        faulty.append(FaultyLLM(client))
        faulty[0].crash_at = {crash_at}
        return faulty[0]

    drive = Drive()
    result = run_use_case(name, wrap_client=wrap, drive=drive)
    check_outcome(result)
    assert drive.crashes == 1


@pytest.mark.parametrize("name", USE_CASES)
def test_crash_after_the_response_ran_does_not_run_it_twice(name):
    backend = CrashingBackend(crash_after_execute=1)
    drive = Drive()
    result = run_use_case(name, lambda _i, _c: LocalOptions(backend=backend), drive=drive)
    check_outcome(result)  # asserts exactly one executed action
    assert drive.crashes == 1
    [(call, _)] = list(backend.executed.values())
    assert call.fencing_token >= 2  # the retry ran under a new lease


def test_crashed_workers_lease_is_fenced_off():
    faulty: list[FaultyLLM] = []

    def wrap(client):
        faulty.append(FaultyLLM(client))
        faulty[0].crash_at = {2}
        return faulty[0]

    stale = []

    class Recording(Drive):
        async def _pass(self, stack, worker):
            lease = stack.executor.acquire(worker.worker_id)
            if lease is None:
                return 0
            stale.append(lease)
            self.leases += 1
            await worker.drive(lease)
            return 1 + await super()._pass(stack, worker)

    result = run_use_case("impossible_travel", wrap_client=wrap, drive=Recording())
    check_outcome(result)
    stack = result.stack
    # Every lease that was superseded is now rejected by the executor.
    first = stale[0]
    run = stack.executor.get(RISKPULSE, first.run_id).run
    assert run.fencing_token > first.fencing_token
    with pytest.raises(FencingTokenRejectedError):
        stack.executor.heartbeat(first)
