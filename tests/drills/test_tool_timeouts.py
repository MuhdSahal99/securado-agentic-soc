"""Drill: tools time out (rules 6, 7 and 8).

A read that times out is a failed tool result the model sees; the run goes
on and cites only evidence it really collected. An approved response that
times out is retried from the checkpoint under the same idempotency key, so
it runs once even when the first attempt did happen; if it keeps failing the
run fails within its retry budget and the orchestration escalates. Nothing
reports an action as done that was not.
"""

import pytest
from drill_support import Drive, FaultyAdapter, TimesOutAfterRunning, hung, only, start
from use_case_suite import RISKPULSE, approver, check_outcome, run_use_case

from securado.contracts.approval import Vote
from securado.harness.state import HarnessState, ToolStatus
from securado.runtime.local import LocalOptions


def options(wrap):
    return lambda _ids, _clock: LocalOptions(wrap_adapter=wrap)


def tool_records(stack, run_id):
    payload = stack.executor.latest_checkpoint(RISKPULSE, run_id).payload
    return [r for s in HarnessState.model_validate(payload).steps for r in s.tool_results]


def test_a_read_timeout_is_a_visible_tool_error_and_the_run_goes_on():
    wrap = only("evidence.query", lambda a: FaultyAdapter(a, always=hung()))
    result = run_use_case("impossible_travel", options(wrap), drive=Drive())
    check_outcome(result)
    investigate = next(c for c in result.final.children if c.node == "investigate")
    [timed_out] = [
        r for r in tool_records(result.stack, investigate.run_id) if r.tool_name == "evidence.query"
    ]
    assert (timed_out.status, timed_out.error_code, timed_out.retryable) == (
        ToolStatus.ERROR,
        "tool.timeout",
        True,
    )
    shown = "\n".join(m.content for r in result.model.requests for m in r.messages)
    assert "Tool failed (tool.timeout)" in shown


@pytest.mark.parametrize("name", ["impossible_travel", "malware_on_host"])
def test_an_approved_response_that_times_out_is_retried_and_runs_once(name):
    tool = load_tool(name)
    wrap = only(tool, lambda a: FaultyAdapter(a, fail_next=[hung()]))
    result = run_use_case(name, options(wrap), drive=Drive())
    check_outcome(result)
    assert wrap.made[tool].calls == 2


@pytest.mark.parametrize("name", ["impossible_travel", "malware_on_host"])
def test_a_response_that_ran_but_timed_out_is_not_run_twice(name):
    tool = load_tool(name)
    wrap = only(tool, TimesOutAfterRunning)
    result = run_use_case(name, options(wrap), drive=Drive())
    check_outcome(result)  # exactly one executed action
    assert wrap.made[tool].calls == 2


def test_a_response_that_never_completes_fails_the_run_and_escalates():
    wrap = only("response.disable_account", lambda a: FaultyAdapter(a, always=hung()))
    stack, view, _ = start("impossible_travel", make_options=options(wrap))
    drive = Drive()
    drive(stack)
    [request] = stack.approvals.list_open(
        RISKPULSE.model_copy(update={"scopes": frozenset({"approvals:read"})})
    )
    stack.approvals.decide(approver("lead-0", "soc-l2"), request.id, Vote.APPROVE)
    drive(stack)

    final = stack.intake.orchestration(RISKPULSE, view.run_id)
    assert final.verdict.escalate is True
    investigate = next(c for c in final.children if c.node == "investigate")
    assert investigate.status.value == "failed"
    record = stack.executor.get(RISKPULSE, investigate.run_id)
    assert wrap.made["response.disable_account"].calls == record.task.budget.max_retries + 1
    action = stack.action_store.get(RISKPULSE, request.action_id)
    assert action.approved is not None and action.executed is None  # requested, never executed
    assert stack.backend.executed == {}
    assert any(i.get("child_failed") == "investigate" for i in final.verdict.issues)


def load_tool(name):
    from use_case_support import load_use_case  # noqa: PLC0415

    [approval] = load_use_case(name).approvals
    return approval["tool"]
