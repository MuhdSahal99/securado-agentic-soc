"""The Tool Gateway's own approval check, independent of the harness."""

from tool_support import CTX, REGISTRY, ScriptedAdapter, grant, invoke, make_call, make_rig

from securado.approvals.gate import APPROVAL_INVALID, APPROVAL_REQUIRED
from securado.contracts.approval import ApproverDecision, Vote
from securado.contracts.tool_call import ToolOutcome

ISOLATE = {"host": "ws-042", "reason": "ransomware"}
OUTPUTS = {
    "response.isolate_host": {"accepted": True, "detail": "ok"},
    "case.add_note": {"note_id": "n1"},
}


def rig_with_outputs():
    return make_rig(
        adapters={n: ScriptedAdapter(output=OUTPUTS.get(n, {})) for n in REGISTRY.names()}
    )


def outcome(inv):
    return inv.result.outcome, inv.result.error_code


def test_destructive_without_approval_is_denied():
    rig = make_rig()
    inv = invoke(rig, make_call(rig, "response.isolate_host", ISOLATE))
    assert outcome(inv) == (ToolOutcome.DENIED, APPROVAL_REQUIRED)
    assert rig.adapters["response.isolate_host"].calls == []


def test_high_write_without_approval_is_denied():
    rig = make_rig()
    args = {"user": "alice", "reason": "compromise"}
    inv = invoke(rig, make_call(rig, "response.disable_account", args))
    assert outcome(inv) == (ToolOutcome.DENIED, APPROVAL_REQUIRED)


def test_approved_call_runs_and_stamps_execution():
    rig = rig_with_outputs()
    approval = grant(rig, "response.isolate_host", ISOLATE)
    inv = invoke(rig, make_call(rig, "response.isolate_host", ISOLATE, approval_id=approval))
    assert outcome(inv) == (ToolOutcome.SUCCESS, None)
    (action,) = rig.actions.for_run(CTX, rig.lease.run_id)
    assert action.executed is not None
    assert action.execution_outcome is ToolOutcome.SUCCESS


def test_approval_for_other_arguments_is_invalid():
    rig = make_rig()
    approval = grant(rig, "response.isolate_host", ISOLATE)
    other = {"host": "dc-01", "reason": "ransomware"}
    inv = invoke(rig, make_call(rig, "response.isolate_host", other, approval_id=approval))
    assert outcome(inv) == (ToolOutcome.DENIED, APPROVAL_INVALID)
    assert rig.adapters["response.isolate_host"].calls == []


def test_approval_for_other_tool_is_invalid():
    rig = make_rig()
    args = {"kind": "ip", "value": "203.0.113.7", "reason": "c2"}
    approval = grant(rig, "response.block_indicator", args)
    call = make_call(rig, "response.isolate_host", ISOLATE, approval_id=approval)
    assert outcome(invoke(rig, call)) == (ToolOutcome.DENIED, APPROVAL_INVALID)


def test_unknown_approval_id_is_invalid():
    rig = make_rig()
    fake = "apr_01HZZZZZZZZZZZZZZZZZZZZZZZ"
    call = make_call(rig, "response.isolate_host", ISOLATE, approval_id=fake)
    assert outcome(invoke(rig, call)) == (ToolOutcome.DENIED, APPROVAL_INVALID)


def test_pending_or_rejected_approval_is_invalid():
    rig = make_rig()
    approval = grant(rig, "response.isolate_host", ISOLATE)
    pending = rig.approvals.get(CTX, approval).model_copy(update={"decisions": ()})
    rig.approvals._items[approval] = pending
    call = make_call(rig, "response.isolate_host", ISOLATE, approval_id=approval)
    assert outcome(invoke(rig, call)) == (ToolOutcome.DENIED, APPROVAL_INVALID)
    reject = ApproverDecision(approver_id="lead-2", vote=Vote.REJECT, decided_at=rig.clock.now())
    rig.approvals.decide(CTX, approval, reject)
    call = make_call(rig, "response.isolate_host", ISOLATE, approval_id=approval)
    assert outcome(invoke(rig, call)) == (ToolOutcome.DENIED, APPROVAL_INVALID)


def test_low_write_needs_no_approval():
    rig = rig_with_outputs()
    inv = invoke(rig, make_call(rig, "case.add_note", {"case_id": "c1", "text": "note"}))
    assert inv.result.outcome is ToolOutcome.SUCCESS
