from datetime import timedelta

import pytest
from pydantic import ValidationError

from securado.common.canonical import sha256_hex
from securado.common.ids import IdPrefix
from securado.common.tenancy import ActorKind
from securado.contracts.action import ActionRecord, Stamp
from securado.contracts.approval import ApprovalRequest, ApprovalStatus, ApproverDecision, Vote
from securado.contracts.audit import AuditEvent
from securado.contracts.tool_call import RiskClass, ToolCall, ToolOutcome, ToolResult

ARGS = {"host": "fin-db-01", "reason": "contain"}
H = "a" * 64


def test_tool_call_args_hash_must_match(ctx, ids, clock):
    common = {
        "run_id": ids.new(IdPrefix.RUN),
        "tool_name": "edr.isolate_host",
        "tool_version": "1.0",
        "args": ARGS,
        "risk_class": RiskClass.HIGH_WRITE,
        "idempotency_key": "iso-1",
        "fencing_token": 3,
    }
    call = ToolCall.new(ctx, ids, clock, args_hash=sha256_hex(ARGS), **common)
    assert call.args_hash == sha256_hex({"reason": "contain", "host": "fin-db-01"})
    with pytest.raises(ValidationError, match="args_hash"):
        ToolCall.new(ctx, ids, clock, args_hash=H, **common)
    with pytest.raises(ValidationError):
        ToolCall.new(ctx, ids, clock, args_hash=sha256_hex(ARGS), **common | {"tool_name": "X"})


def test_tool_result_error_rules(ctx, ids, clock):
    base = {"tool_call_id": ids.new(IdPrefix.TOOL_CALL), "latency_ms": 12}
    ok = ToolResult.new(ctx, ids, clock, outcome=ToolOutcome.SUCCESS, output={"n": 1}, **base)
    assert ok.error_code is None
    ToolResult.new(ctx, ids, clock, outcome="timeout", error_code="t", retryable=True, **base)
    with pytest.raises(ValidationError):
        ToolResult.new(ctx, ids, clock, outcome="error", **base)
    with pytest.raises(ValidationError):
        ToolResult.new(ctx, ids, clock, outcome="success", error_code="x", **base)


def approval(ctx, ids, clock, **over):
    fields = {
        "run_id": ids.new(IdPrefix.RUN),
        "action_id": ids.new(IdPrefix.ACTION),
        "requested_by": "agent-investigation",
        "action_summary": "Isolate fin-db-01",
        "rationale": "Impossible travel plus malware beacon",
        "risk_class": RiskClass.HIGH_WRITE,
        "approver_group": "soc-l2",
        "expires_at": clock.now() + timedelta(hours=1),
    } | over
    return ApprovalRequest.new(ctx, ids, clock, **fields)


def vote(who, v, at):
    return ApproverDecision(approver_id=who, vote=v, decided_at=at)


def test_two_person_approval(ctx, ids, clock):
    req = approval(ctx, ids, clock, required_approvals=2)
    now = clock.now()
    req = req.with_decision(vote("alice", Vote.APPROVE, now))
    assert req.status(now) is ApprovalStatus.PENDING
    req = req.with_decision(vote("bob", Vote.APPROVE, now))
    assert req.status(now) is ApprovalStatus.APPROVED
    with pytest.raises(ValueError, match="no longer pending"):
        req.with_decision(vote("carol", Vote.REJECT, now))


def test_approval_guards(ctx, ids, clock):
    req = approval(ctx, ids, clock)
    now = clock.now()
    assert req.status(now + timedelta(hours=2)) is ApprovalStatus.EXPIRED
    assert req.with_decision(vote("alice", Vote.REJECT, now)).status(now) is ApprovalStatus.REJECTED
    with pytest.raises(ValidationError, match="own request"):
        req.with_decision(vote("agent-investigation", Vote.APPROVE, now))
    with pytest.raises(ValidationError, match="expires_at"):
        approval(ctx, ids, clock, expires_at=clock.now())


def action(ctx, ids, clock, risk=RiskClass.HIGH_WRITE, **over):
    t = clock.now()
    fields = {
        "run_id": ids.new(IdPrefix.RUN),
        "tool_name": "edr.isolate_host",
        "args_hash": sha256_hex(ARGS),
        "risk_class": risk,
        "idempotency_key": "iso-1",
        "requested": Stamp(actor_id="agent-inv", actor_kind=ActorKind.AGENT, at=t),
    } | over
    return ActionRecord.new(ctx, ids, clock, **fields)


def test_action_lifecycle(ctx, ids, clock):
    t = clock.now()
    human = Stamp(actor_id="alice", actor_kind=ActorKind.HUMAN, at=t + timedelta(minutes=1))
    rec = action(ctx, ids, clock, approved=human, approval_id=ids.new(IdPrefix.APPROVAL))
    rec = rec.evolve(
        executed=Stamp(actor_id="tool-gw", actor_kind=ActorKind.SYSTEM, at=t + timedelta(2)),
        execution_outcome=ToolOutcome.SUCCESS,
    )
    assert rec.executed is not None


def test_action_guards(ctx, ids, clock):
    t = clock.now()
    agent = Stamp(actor_id="agent-inv", actor_kind=ActorKind.AGENT, at=t)
    system = Stamp(actor_id="policy", actor_kind=ActorKind.SYSTEM, at=t)
    with pytest.raises(ValidationError, match="agent cannot approve"):
        action(ctx, ids, clock, risk=RiskClass.LOW_WRITE, approved=agent)
    with pytest.raises(ValidationError, match="human approval"):
        action(ctx, ids, clock, approved=system)
    assert action(ctx, ids, clock, risk=RiskClass.LOW_WRITE, approved=system).approved
    with pytest.raises(ValidationError, match="in order"):
        action(ctx, ids, clock, executed=system, execution_outcome="success")
    early = Stamp(actor_id="alice", actor_kind=ActorKind.HUMAN, at=t - timedelta(1))
    with pytest.raises(ValidationError, match="backwards"):
        action(ctx, ids, clock, approved=early, approval_id=ids.new(IdPrefix.APPROVAL))


def test_audit_genesis_rule(ctx, ids, clock):
    base = {"actor_id": "sys", "actor_kind": "system", "action": "run.created"}
    base |= {"payload_sha256": H, "hash": H}
    AuditEvent.new(ctx, ids, clock, seq=0, prev_hash=None, **base)
    AuditEvent.new(ctx, ids, clock, seq=1, prev_hash=H, **base)
    for seq, prev in ((0, H), (1, None)):
        with pytest.raises(ValidationError, match="prev_hash"):
            AuditEvent.new(ctx, ids, clock, seq=seq, prev_hash=prev, **base)
