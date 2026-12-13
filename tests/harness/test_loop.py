from datetime import timedelta

import pytest
from loop_support import CTX, make_rig, once, submit

from securado.audit.writer import verify_chain
from securado.common.errors import UpstreamUnavailableError, ValidationFailedError
from securado.contracts.run import RunState
from securado.contracts.task import Role
from securado.executor.memory import InMemoryExecutor
from securado.gateways.llm.fake import CallTool, Fail, Say
from securado.harness.loop import RISK_CEILING, TOOL_NOT_AVAILABLE
from securado.harness.state import HarnessState, ToolStatus


@pytest.fixture
def executor(ids, clock):
    return InMemoryExecutor(ids, clock)


def last_state(executor, run_id):
    return HarnessState.model_validate(executor.latest_checkpoint(CTX, run_id).payload)


def test_scripted_run_completes_with_audit_and_traces(executor, ids, clock):
    run = submit(executor, ids, clock)
    rig = make_rig(
        executor,
        ids,
        clock,
        [
            CallTool("evidence.query", {"user": "alice"}),
            CallTool("case.add_note", {"text": "checked sign-ins"}),
            Say("Benign: travel matches VPN egress. Evidence cited."),
        ],
    )
    outcome = once(rig, "w1")
    assert outcome.state is RunState.SUCCEEDED
    assert outcome.steps == 3
    stored = executor.get(CTX, run.id).run
    assert stored.steps == 3 and stored.tokens > 0 and stored.cost_usd > 0
    assert [c.tool_name for c in rig.tools.calls] == ["evidence.query", "case.add_note"]
    assert all(c.fencing_token == 1 for c in rig.tools.calls)
    state = last_state(executor, run.id)
    assert state.final_answer.startswith("Benign")
    assert len(state.evidence_ids) == 1
    events = rig.audit.read(CTX)
    assert verify_chain(events).ok
    actions = [e.action for e in events]
    assert actions.count("policy.decision") == 2
    assert actions.count("tool.invoked") == 2
    assert actions.count("run.step") == 3
    assert actions[-1] == "run.finished"
    names = {s.name for s in rig.spans.get_finished_spans()}
    assert names >= {
        "harness.run",
        "harness.step",
        "llm.call",
        "tool.call",
        "policy.decision",
        "executor.checkpoint",
    }
    assert all(s.attributes["securado.tenant_id"] == "acme" for s in rig.spans.get_finished_spans())


def test_second_step_sees_first_tool_result(executor, ids, clock):
    submit(executor, ids, clock)
    rig = make_rig(executor, ids, clock, [CallTool("evidence.query", {"q": 1}), Say("done")])
    once(rig, "w1")
    second = rig.llm.requests[1]
    assert second.messages[-1].tool_use_id == "toolu_fake_1"
    assert "<untrusted_data" in second.messages[-1].content


def test_unlisted_tool_is_denied_and_run_continues(executor, ids, clock):
    run = submit(executor, ids, clock)
    rig = make_rig(executor, ids, clock, [CallTool("ml.score"), CallTool("nope.tool"), Say("ok")])
    outcome = once(rig, "w1")
    assert outcome.state is RunState.SUCCEEDED
    assert rig.tools.calls == []
    records = [s.tool_results[0] for s in last_state(executor, run.id).steps[:2]]
    assert {(r.status, r.rule_id) for r in records} == {(ToolStatus.DENIED, TOOL_NOT_AVAILABLE)}


def test_destructive_call_parks_run_for_approval(executor, ids, clock):
    run = submit(executor, ids, clock)
    rig = make_rig(executor, ids, clock, [CallTool("response.isolate_host", {"host": "h1"})])
    outcome = once(rig, "w1")
    assert outcome.state is RunState.WAITING_APPROVAL
    assert rig.tools.calls == []
    record = last_state(executor, run.id).steps[0].tool_results[0]
    assert record.status is ToolStatus.APPROVAL_REQUIRED
    assert record.rule_id == "destructive.critical-two-person"
    assert "approval.wait" in {s.name for s in rig.spans.get_finished_spans()}
    assert "approval.required" in [e.action for e in rig.audit.read(CTX)]
    assert once(rig, "w2") is None

    executor.resume_waiting(CTX, run.id)
    resumed = make_rig(
        executor,
        ids,
        clock,
        [Say("Waiting on approval; summary filed.")],
        approvals=rig.harness._d.approvals,
    )
    assert once(resumed, "w2").state is RunState.SUCCEEDED
    assert "waiting for human approval" in resumed.llm.requests[0].messages[-1].content


def test_role_risk_ceiling_denies_before_policy(executor, ids, clock):
    run = submit(executor, ids, clock)
    rig = make_rig(executor, ids, clock, [CallTool("response.isolate_host"), Say("ok")])
    profile = rig.harness._d.profiles[Role.INVESTIGATION]
    rig.harness._d.profiles[Role.INVESTIGATION] = profile.model_copy(
        update={"risk_ceiling": "low_write"}
    )
    once(rig, "w1")
    record = last_state(executor, run.id).steps[0].tool_results[0]
    assert (record.status, record.rule_id) == (ToolStatus.DENIED, RISK_CEILING)


def test_terminal_llm_error_fails_run(executor, ids, clock):
    run = submit(executor, ids, clock)
    rig = make_rig(executor, ids, clock, [Fail(ValidationFailedError("bad response"))])
    outcome = once(rig, "w1")
    assert outcome.state is RunState.FAILED
    assert executor.get(CTX, run.id).run.state_reason == "error: validation_failed"


def test_retryable_llm_error_leaves_retry_to_executor(executor, ids, clock):
    run = submit(executor, ids, clock)
    rig = make_rig(executor, ids, clock, [Fail(UpstreamUnavailableError("bedrock down"))])
    with pytest.raises(UpstreamUnavailableError):
        once(rig, "w1")
    assert executor.get(CTX, run.id).run.state is RunState.RUNNING
    clock.advance(timedelta(minutes=2))
    retry = make_rig(executor, ids, clock, [Say("recovered")])
    assert once(retry, "w2").state is RunState.SUCCEEDED


def test_missing_role_profile_fails_run(executor, ids, clock):
    submit(executor, ids, clock, role=Role.TRIAGE)
    rig = make_rig(executor, ids, clock, [Say("x")])
    outcome = once(rig, "w1")
    assert outcome.state is RunState.FAILED
    assert outcome.reason == "error: configuration"


def test_cancel_during_tool_call_revokes_authority(executor, ids, clock):
    run = submit(executor, ids, clock)

    def cancel(ctx, call):
        executor.cancel(CTX, call.run_id, "analyst took over")

    rig = make_rig(
        executor, ids, clock, [CallTool("evidence.query"), Say("late")], on_invoke=cancel
    )
    outcome = once(rig, "w1")
    assert outcome.state is RunState.CANCELLED
    assert outcome.reason == "lost authority"
    assert rig.llm.remaining == 1
    assert executor.latest_checkpoint(CTX, run.id) is None
