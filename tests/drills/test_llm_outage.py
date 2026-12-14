"""Drill: the model provider fails (rules 6 and 7).

Short blips are absorbed by the LLM Gateway (retries, then the fallback
model). A failed call leaves the run to the executor, which retries it from
its checkpoint. A long outage ends every run within its retry budget, the
orchestration escalates with an explicit reason, nothing is executed, and
manual case work in RiskPulse keeps working.
"""

import asyncio

import pytest
from drill_support import Drive, start, wrapper
from use_case_suite import RISKPULSE, check_outcome, run_use_case

from securado.audit.hashing import hash_payload
from securado.common.errors import RateLimitedError, UpstreamTimeoutError, UpstreamUnavailableError
from securado.contracts.case import CaseStatus
from securado.contracts.run import RunState
from securado.orchestrator.workflow import Outcome

GATEWAY_ATTEMPTS = 6  # configs/llm/models.yaml: 3 attempts x (primary + fallback)
ERRORS = [
    UpstreamUnavailableError("bedrock 503"),
    UpstreamTimeoutError("bedrock timeout"),
    RateLimitedError("bedrock throttled"),
]


def attempt_payload(code, attempt, attempts):
    return hash_payload(
        {
            "code": code,
            "attempt": attempt,
            "max_attempts": attempts,
            "exhausted": attempt >= attempts,
        }
    )


def actions(stack, name):
    return [e for e in stack.audit.read(RISKPULSE) if e.action == name]


@pytest.mark.parametrize("error", ERRORS, ids=lambda e: e.code)
def test_blips_are_absorbed_by_the_gateway(error):
    wrap, _ = wrapper(lambda f: f.fail_next.extend([error] * (GATEWAY_ATTEMPTS - 1)))
    result = run_use_case("impossible_travel", wrap_client=wrap, drive=Drive())
    check_outcome(result)
    assert actions(result.stack, "run.attempt_failed") == []


def test_a_failed_call_is_retried_by_the_executor_from_the_checkpoint():
    error = UpstreamUnavailableError("bedrock 503")
    wrap, _ = wrapper(lambda f: f.fail_next.extend([error] * GATEWAY_ATTEMPTS))
    result = run_use_case("impossible_travel", wrap_client=wrap, drive=Drive())
    check_outcome(result)
    [failed] = actions(result.stack, "run.attempt_failed")
    assert failed.payload_sha256 == attempt_payload("upstream_unavailable", 1, 3)


def test_long_outage_escalates_explicitly_and_manual_work_continues():
    wrap, built = wrapper(lambda f: setattr(f, "down", UpstreamUnavailableError("region down")))
    stack, view, case_id = start("impossible_travel", wrap_client=wrap)
    Drive()(stack)

    final = stack.intake.orchestration(RISKPULSE, view.run_id)
    assert final.state is RunState.SUCCEEDED
    assert final.outcome is Outcome.ESCALATE
    assert final.verdict.verdict == "inconclusive"
    assert final.verdict.escalate is True
    [child] = final.children
    assert child.status.value == "failed"

    # Bounded: each attempt is one gateway call of 6 tries, and attempts stop at max_retries + 1.
    record = stack.executor.get(RISKPULSE, child.run_id)
    attempts = record.task.budget.max_retries + 1
    assert record.run.state is RunState.FAILED
    assert "retries exhausted" in (record.run.state_reason or "")
    assert built[0].calls == attempts * GATEWAY_ATTEMPTS

    # Visible: every failed attempt and the escalation are in the audit trail.
    failed = actions(stack, "run.attempt_failed")
    assert [e.payload_sha256 for e in failed] == [
        attempt_payload("upstream_unavailable", n, attempts) for n in range(1, attempts + 1)
    ]
    assert len(actions(stack, "orchestrator.completed")) == 1

    # Nothing happened to the world, and RiskPulse still works for people.
    assert stack.backend.executed == {}
    case = asyncio.run(stack.riskpulse.get_case(RISKPULSE, case_id))
    assert case.status is CaseStatus.OPEN
    note = asyncio.run(
        stack.riskpulse.add_note(
            RISKPULSE, case_id, text="Analyst: handling manually", idempotency_key="m1"
        )
    )
    assert note.text.startswith("Analyst")
