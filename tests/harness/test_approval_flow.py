"""Approval flow through the real harness, policy engine and gateways."""

import asyncio
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from securado.common.clock import FrozenClock
from securado.common.ids import SequentialIdFactory
from securado.common.tenancy import ActorKind, TenantContext
from securado.contracts.approval import ApprovalStatus, Vote
from securado.contracts.run import RunState
from securado.contracts.task import Role
from securado.gateways.agentic.service import CreateRunRequest
from securado.gateways.llm.fake import CallTool, FakeLLM, Say
from securado.harness.state import HarnessState, ToolStatus
from securado.harness.tracing import in_memory_tracer
from securado.runtime.local import build_local_stack

ROOT = Path(__file__).resolve().parents[2]
ANALYST = TenantContext(
    tenant_id="acme",
    actor_id="analyst-1",
    actor_kind=ActorKind.HUMAN,
    scopes=frozenset({"runs:create", "runs:read", "runs:cancel"}),
)
ISOLATE = {"host": "ws-042", "reason": "Beacon to known C2 every 60s"}


def approver(name):
    scopes = frozenset({"approvals:decide", "approver:soc-l3"})
    return TenantContext(tenant_id="acme", actor_id=name, actor_kind=ActorKind.HUMAN, scopes=scopes)


class Flow:
    def __init__(self, script):
        self.clock = FrozenClock(datetime(2026, 6, 1, 8, tzinfo=UTC))
        self.ids = SequentialIdFactory()
        self.llm = FakeLLM(script)
        tracer, _ = in_memory_tracer()

        async def sleep(_s):
            return None

        self.stack = build_local_stack(
            ROOT, client=self.llm, ids=self.ids, clock=self.clock, tracer=tracer, sleep=sleep
        )
        request = CreateRunRequest(
            objective="Contain ransomware on ws-042", role=Role.INVESTIGATION
        )
        self.run, _ = self.stack.agentic.create(ANALYST, request, "alert-7")

    def work(self):
        return asyncio.run(self.stack.harness.run_once("w1"))

    def pending(self):
        (request,) = self.stack.approval_store.list_open(ANALYST, self.clock.now())
        return request

    def records(self):
        payload = self.stack.executor.latest_checkpoint(ANALYST, self.run.run_id).payload
        return [r for s in HarnessState.model_validate(payload).steps for r in s.tool_results]

    def executed(self):
        return [call.tool_name for call, _ref in self.stack.backend.executed.values()]


def test_approved_destructive_call_runs_exactly_as_proposed():
    flow = Flow([CallTool("response.isolate_host", ISOLATE), Say("Host isolated; verify next.")])
    assert flow.work().state is RunState.WAITING_APPROVAL
    assert flow.executed() == []
    request = flow.pending()
    assert request.required_approvals == 2  # destructive on an unknown-criticality asset
    flow.stack.approvals.decide(approver("lead-1"), request.id, Vote.APPROVE)
    assert flow.work() is None  # one vote is not enough; the run stays parked
    flow.stack.approvals.decide(approver("lead-2"), request.id, Vote.APPROVE, "C2 confirmed")
    outcome = flow.work()
    assert outcome.state is RunState.SUCCEEDED
    assert flow.executed() == ["response.isolate_host"]
    (call, _) = next(iter(flow.stack.backend.executed.values()))
    assert call.args == ISOLATE
    assert call.approval_id == request.id
    (record,) = flow.records()
    assert (record.status, record.approval_id) == (ToolStatus.SUCCESS, request.id)
    (action,) = flow.stack.action_store.for_run(ANALYST, flow.run.run_id)
    assert [action.requested.actor_kind, action.approved.actor_id] == [ActorKind.AGENT, "lead-2"]
    assert action.executed is not None


@pytest.mark.parametrize("ending", ["reject", "expire"])
def test_refused_call_never_runs_and_the_model_is_told(ending):
    flow = Flow([CallTool("response.isolate_host", ISOLATE), Say("Escalated to on-call instead.")])
    flow.work()
    request = flow.pending()
    if ending == "reject":
        flow.stack.approvals.decide(approver("lead-1"), request.id, Vote.REJECT, "CFO laptop")
    else:
        flow.clock.advance(timedelta(minutes=31))
        assert flow.stack.approvals.sweep() == 1
    assert flow.work().state is RunState.SUCCEEDED
    assert flow.executed() == []
    (record,) = flow.records()
    assert record.status is ToolStatus.DENIED
    expected = "rejected" if ending == "reject" else "expired"
    assert record.rule_id == f"approval.{expected}"
    assert "approval was not granted" in flow.llm.requests[-1].messages[-1].content


def test_repeat_proposal_reuses_the_open_request():
    flow = Flow(
        [
            CallTool("response.isolate_host", ISOLATE),
            CallTool("response.isolate_host", ISOLATE),
            Say("x"),
        ]
    )
    flow.work()
    first = flow.pending()
    flow.stack.executor.resume_waiting(ANALYST, flow.run.run_id)  # e.g. an operator nudges it
    assert flow.work().state is RunState.WAITING_APPROVAL
    assert flow.pending().id == first.id
    assert (
        flow.stack.approval_store.get(ANALYST, first.id).status(flow.clock.now())
        is ApprovalStatus.PENDING
    )


def test_a_decision_that_lands_before_the_run_parks_still_wakes_it():
    """A fast approver decides while the run is still RUNNING (ADR-0027)."""
    flow = Flow([CallTool("response.isolate_host", ISOLATE), Say("Isolated.")])
    service = flow.stack.approvals
    original_open = service.open

    def open_and_decide_at_once(*args, **kwargs):
        action, request = original_open(*args, **kwargs)
        for lead in ("lead-1", "lead-2")[: request.required_approvals]:
            service.decide(approver(lead), request.id, Vote.APPROVE)
        return action, request

    service.open = open_and_decide_at_once  # the race, made deterministic
    flow.work()
    assert flow.stack.executor.get(ANALYST, flow.run.run_id).run.state is RunState.QUEUED
    outcome = flow.work()
    assert outcome.state is RunState.SUCCEEDED
    assert len(flow.stack.backend.executed) == 1
