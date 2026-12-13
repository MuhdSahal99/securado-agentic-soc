"""The shared executor contract against Postgres, plus concurrency checks.

Integration: needs SECURADO_DATABASE_URL (see `make dev`). Truncates the
runtime tables, so point it at a test database only.
"""

import os
import threading
from datetime import timedelta

import psycopg
import pytest
from executor_contract import *  # noqa: F403

from securado.common.ids import UlidFactory
from securado.contracts.run import RunState
from securado.executor.interface import RunUsage
from securado.executor.postgres import PostgresExecutor, ensure_schema

DSN = os.environ.get("SECURADO_DATABASE_URL", "")
pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(not DSN, reason="SECURADO_DATABASE_URL not set"),
]


@pytest.fixture
def executor(clock):
    ensure_schema(DSN)
    with psycopg.connect(DSN) as conn:
        conn.execute("TRUNCATE run_checkpoints, runs")
    return PostgresExecutor(DSN, UlidFactory(), clock)


def test_concurrent_workers_never_share_a_run(executor, ctx, make_task):
    for i in range(20):
        executor.submit(ctx, make_task(ctx, key=f"k{i}"))
    leases, errors = [], []

    def worker(name):
        try:
            while (lease := executor.acquire(name, 30)) is not None:
                leases.append(lease)
        except Exception as exc:
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(f"w{i}",)) for i in range(5)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == []
    assert len(leases) == 20
    assert len({lease.run_id for lease in leases}) == 20


def test_state_survives_a_new_executor_instance(executor, ctx, make_task, clock):
    run = executor.submit(ctx, make_task(ctx))
    lease = executor.acquire("w1", 30)
    executor.save_checkpoint(lease, {"step": 4}, RunUsage(steps=4))
    clock.advance(timedelta(seconds=30))
    restarted = PostgresExecutor(DSN, UlidFactory(), clock)
    new = restarted.acquire("w2", 30)
    assert new.run_id == run.id
    assert restarted.latest_checkpoint(ctx, run.id).payload == {"step": 4}
    assert restarted.finish(new, RunState.SUCCEEDED, "done").state is RunState.SUCCEEDED


def test_parent_is_never_stranded_when_its_child_ends_while_it_parks(executor, ctx, make_task):
    """Race a parent parking against its only child finishing, many times."""
    for i in range(15):
        parent = executor.submit(ctx, make_task(ctx, key=f"p{i}"))
        parent_lease = executor.acquire_run(ctx, parent.id, "orchestrator", 30)
        child_task = make_task(ctx, key=f"c{i}").model_copy(update={"parent_run_id": parent.id})
        child = executor.submit(ctx, child_task)
        child_lease = executor.acquire_run(ctx, child.id, "w1", 30)
        barrier, errors = threading.Barrier(2), []

        def park(lease=parent_lease, kid=child.id, barrier=barrier, errors=errors):
            barrier.wait()
            try:
                executor.wait_for_children(lease, [kid], "waiting")
            except Exception as exc:
                errors.append(exc)

        def end(lease=child_lease, barrier=barrier):
            barrier.wait()
            executor.finish(lease, RunState.SUCCEEDED, "done")

        threads = [threading.Thread(target=park), threading.Thread(target=end)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert errors == []
        state = executor.get(ctx, parent.id).run.state
        assert state in {RunState.QUEUED, RunState.RUNNING}, state
