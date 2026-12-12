"""Phase 2 acceptance (spec section 12), run against every DurableExecutor.

1. A scripted FakeLLM run completes.
2. It resumes after a simulated crash, from the last checkpoint.
3. It hits each budget stop: steps, tokens, cost, wall time, tool calls,
   retries, and the tenant's daily budget.
"""

from datetime import timedelta
from decimal import Decimal

import pytest
from loop_support import CTX, make_rig, once, submit

from securado.audit.writer import verify_chain
from securado.contracts.run import RunState
from securado.executor.core import ATTEMPTS_EXHAUSTED
from securado.gateways.llm.fake import CallTool, Fail, Say
from securado.harness.budgets import InMemoryTenantLedger, TenantLimits
from securado.harness.state import HarnessState

LEASE_EXPIRY = timedelta(seconds=61)


class SimulatedCrash(BaseException):
    """Stands in for a killed worker: nothing in the harness catches it."""


def final_state(executor, run_id):
    return HarnessState.model_validate(executor.latest_checkpoint(CTX, run_id).payload)


def queries(n):
    return [CallTool("evidence.query", {"q": i}) for i in range(n)]


def test_scripted_run_completes(executor, ids, clock):
    run = submit(executor, ids, clock)
    rig = make_rig(
        executor,
        ids,
        clock,
        [
            CallTool("evidence.query", {"user": "alice"}),
            CallTool("user.context", {"user": "alice"}),
            CallTool("case.add_note", {"text": "VPN egress matches"}),
            Say("Verdict: benign. Cites the evidence above."),
        ],
    )
    outcome = once(rig, "w1")
    assert outcome.state is RunState.SUCCEEDED
    assert outcome.steps == 4
    assert executor.latest_checkpoint(CTX, run.id).seq == 3
    assert final_state(executor, run.id).final_answer.startswith("Verdict")
    assert verify_chain(rig.audit.read(CTX)).ok
    assert rig.llm.remaining == 0


def test_resumes_after_simulated_crash(executor, ids, clock):
    run = submit(executor, ids, clock)
    first = make_rig(
        executor,
        ids,
        clock,
        [
            CallTool("evidence.query", {"user": "alice"}),
            CallTool("user.context", {"user": "alice"}),
            Fail(SimulatedCrash()),
        ],
    )
    audit = first.audit
    with pytest.raises(SimulatedCrash):
        once(first, "w1")
    assert executor.get(CTX, run.id).run.state is RunState.RUNNING
    assert once(make_rig(executor, ids, clock, []), "w2") is None

    clock.advance(LEASE_EXPIRY)
    second = make_rig(
        executor,
        ids,
        clock,
        [
            CallTool("case.add_note", {"text": "summary"}),
            Say("Verdict: benign."),
        ],
        audit=audit,
    )
    outcome = once(second, "w2")

    assert outcome.state is RunState.SUCCEEDED
    assert outcome.steps == 4
    assert [c.tool_name for c in first.tools.calls] == ["evidence.query", "user.context"]
    assert [c.tool_name for c in second.tools.calls] == ["case.add_note"]
    assert second.tools.calls[0].fencing_token > first.tools.calls[-1].fencing_token
    resumed_view = second.llm.requests[0].messages
    assert [m.tool_use_id for m in resumed_view if m.tool_use_id] == [
        "toolu_fake_1",
        "toolu_fake_2",
    ]
    state = final_state(executor, run.id)
    assert state.usage.retries == 1
    assert len(state.evidence_ids) == 2
    assert verify_chain(audit.read(CTX)).ok


@pytest.mark.parametrize(
    ("budget", "script", "advance", "reason"),
    [
        ({"max_steps": 2}, queries(5), None, "budget exceeded: steps"),
        ({"max_tokens": 300}, queries(5), None, "budget exceeded: tokens"),
        ({"max_cost_usd": Decimal("0.0001")}, queries(5), None, "budget exceeded: cost"),
        ({"max_wall_seconds": 30}, queries(5), timedelta(seconds=31), "budget exceeded: wall_time"),
        ({"max_tool_calls": 1}, queries(5), None, "budget exceeded: tool_calls"),
    ],
    ids=["steps", "tokens", "cost", "wall_time", "tool_calls"],
)
def test_each_run_budget_stops(executor, ids, clock, budget, script, advance, reason):  # noqa: PLR0917
    run = submit(executor, ids, clock, **budget)

    def tick(ctx, call):
        if advance is not None:
            clock.advance(advance)

    rig = make_rig(executor, ids, clock, script, on_invoke=tick)
    outcome = once(rig, "w1")
    stored = executor.get(CTX, run.id).run
    assert outcome.state is RunState.FAILED
    assert stored.state is RunState.FAILED
    assert stored.state_reason == reason
    assert rig.audit.read(CTX)[-1].action == "run.finished"
    assert rig.llm.remaining > 0
    state = final_state(executor, run.id)
    if "max_steps" in budget:
        assert state.usage.steps == 2
    if "max_tool_calls" in budget:
        assert len(rig.tools.calls) == 1


def test_retry_budget_stops_after_repeated_crashes(executor, ids, clock):
    run = submit(executor, ids, clock, max_retries=1)
    for worker in ("w1", "w2"):
        rig = make_rig(executor, ids, clock, [Fail(SimulatedCrash())])
        with pytest.raises(SimulatedCrash):
            once(rig, worker)
        clock.advance(LEASE_EXPIRY)
    assert once(make_rig(executor, ids, clock, [Say("never")]), "w3") is None
    stored = executor.get(CTX, run.id).run
    assert stored.state is RunState.FAILED
    assert stored.state_reason == ATTEMPTS_EXHAUSTED


def test_tenant_daily_budget_stops_new_work(executor, ids, clock):
    ledger = InMemoryTenantLedger(
        {}, default=TenantLimits(max_tokens_per_day=100, max_cost_usd_per_day=Decimal(10))
    )
    submit(executor, ids, clock, key="a")
    assert once(make_rig(executor, ids, clock, [Say("done")], ledger=ledger), "w1").state is (
        RunState.SUCCEEDED
    )
    second = submit(executor, ids, clock, key="b")
    rig = make_rig(executor, ids, clock, [Say("never")], ledger=ledger)
    outcome = once(rig, "w1")
    assert outcome.state is RunState.FAILED
    assert executor.get(CTX, second.id).run.state_reason == "tenant daily budget exhausted"
    assert rig.llm.requests == []


def test_repeated_identical_call_stops_as_loop(executor, ids, clock):
    run = submit(executor, ids, clock)
    script = [CallTool("evidence.query", {"q": "same"}) for _ in range(5)]
    outcome = once(make_rig(executor, ids, clock, script), "w1")
    assert outcome.state is RunState.FAILED
    assert executor.get(CTX, run.id).run.state_reason.startswith("evidence.query called 3 times")
