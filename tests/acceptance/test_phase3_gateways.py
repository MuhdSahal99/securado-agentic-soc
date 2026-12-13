"""Phase 3 acceptance (spec section 12): schema, authz, idempotency and
fencing, end to end through the Agentic, LLM and Tool Gateways with the
real harness, policy engine and mock tools. No gateway is bypassed."""

import asyncio
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from securado.audit.writer import InMemoryAuditSink, verify_chain
from securado.common.canonical import sha256_hex
from securado.common.clock import FrozenClock
from securado.common.errors import (
    FencingTokenRejectedError,
    UpstreamUnavailableError,
)
from securado.common.ids import SequentialIdFactory
from securado.common.tenancy import ActorKind, TenantContext
from securado.contracts.incident import Severity
from securado.contracts.run import RunState
from securado.contracts.task import Role, Task
from securado.contracts.tool_call import ToolCall, ToolOutcome
from securado.gateways.agentic.service import CreateRunRequest
from securado.gateways.llm.fake import CallTool, Fail, FakeLLM, Say
from securado.harness.state import HarnessState, ToolStatus
from securado.harness.tracing import in_memory_tracer
from securado.runtime.local import LocalOptions, build_local_stack

ROOT = Path(__file__).resolve().parents[2]
ANALYST = TenantContext(
    tenant_id="acme",
    actor_id="analyst-1",
    actor_kind=ActorKind.HUMAN,
    scopes=frozenset({"runs:create", "runs:read", "runs:cancel"}),
)
LEASE_EXPIRY = timedelta(seconds=61)
CASE = "RP-000001"
NOTE = {"case_id": CASE, "text": "Frankfurt sign-in came from a hosting provider"}


class SimulatedCrash(BaseException):
    """A killed worker: nothing in the harness catches it."""


class CrashOnFirstWrite(InMemoryAuditSink):
    """Dies right after a write tool ran and before the step is checkpointed."""

    crashed = False

    def append(self, ctx, *, action, payload, run_id=None):
        event = super().append(ctx, action=action, payload=payload, run_id=run_id)
        if action == "tool.invoked" and payload.get("tool") == "case.add_note" and not self.crashed:
            self.crashed = True
            raise SimulatedCrash
        return event


class World:
    def __init__(self, client, audit=None, objective="Investigate impossible travel for alice"):
        self.clock = FrozenClock(datetime(2026, 6, 1, 8, tzinfo=UTC))
        self.ids = SequentialIdFactory()
        self.client = client
        self.sleeps = []
        tracer, _spans = in_memory_tracer()

        async def sleep(seconds):
            self.sleeps.append(seconds)

        if audit is not None:
            audit = audit(self.ids, self.clock)
        options = LocalOptions(audit=audit)
        self.stack = build_local_stack(
            ROOT,
            client=client,
            ids=self.ids,
            clock=self.clock,
            tracer=tracer,
            sleep=sleep,
            options=options,
        )
        asyncio.run(
            self.stack.riskpulse.create_case(
                ANALYST, title="Impossible travel", severity=Severity.HIGH, idempotency_key="c"
            )
        )
        request = CreateRunRequest(objective=objective, role=Role.INVESTIGATION)
        self.run, created = self.stack.agentic.create(ANALYST, request, "alert-42")
        assert created

    def work(self, worker="w1"):
        return asyncio.run(self.stack.harness.run_once(worker))

    def notes(self):
        return asyncio.run(self.stack.riskpulse.list_notes(ANALYST, CASE))

    def records(self):
        payload = self.stack.executor.latest_checkpoint(ANALYST, self.run.run_id).payload
        return [r for s in HarnessState.model_validate(payload).steps for r in s.tool_results]

    def actions(self):
        return [e.action for e in self.stack.audit.read(ANALYST)]


def test_end_to_end_run_through_all_gateways():
    world = World(
        FakeLLM(
            [
                CallTool("evidence.query", {"query": "signin user=alice"}),
                CallTool("asset.context", {"host": "ws-042"}),
                CallTool("case.add_note", NOTE),
                Say("Verdict: likely compromise; see evidence and note."),
            ]
        )
    )
    outcome = world.work()
    assert outcome.state is RunState.SUCCEEDED
    assert world.stack.agentic.get(ANALYST, world.run.run_id).state is RunState.SUCCEEDED
    assert [r.status for r in world.records()] == [ToolStatus.SUCCESS] * 3
    assert len(world.notes()) == 1
    assert world.actions().count("tool.gateway") == 3
    assert world.actions()[0] == "run.created"
    assert verify_chain(world.stack.audit.read(ANALYST)).ok
    assert world.client.requests[0].model == "fake-llm-1"


# --- schema ---------------------------------------------------------------


def test_schema_violation_is_denied_and_the_run_recovers():
    world = World(
        FakeLLM(
            [
                CallTool("evidence.query", {"q": "signin", "rm": "-rf"}),
                CallTool("evidence.query", {"query": "signin user=alice"}),
                Say("Verdict: benign."),
            ]
        )
    )
    assert world.work().state is RunState.SUCCEEDED
    bad, good = world.records()
    assert (bad.status, bad.error_code) == (ToolStatus.ERROR, "tool.input_invalid")
    assert good.status is ToolStatus.SUCCESS


# --- authz ----------------------------------------------------------------


def test_tool_outside_role_profile_never_reaches_the_gateway():
    world = World(
        FakeLLM([CallTool("notify.send", {"channel": "soc-oncall", "message": "hi"}), Say("done")])
    )
    assert world.work().state is RunState.SUCCEEDED
    (record,) = world.records()
    assert record.status is ToolStatus.DENIED
    assert "tool.gateway" not in world.actions()
    assert world.stack.backend.executed == {}


def gateway_call(world, ctx, name, args, *, run_id, token):
    descriptor = world.stack.tools.describe(ctx, name)
    return ToolCall.new(
        ctx,
        world.ids,
        world.clock,
        run_id=run_id,
        tool_name=name,
        tool_version=descriptor.version,
        args=args,
        args_hash=sha256_hex(args),
        risk_class=descriptor.risk_class,
        idempotency_key="direct",
        fencing_token=token,
    )


def test_gateway_enforces_role_and_scope_on_its_own():
    world = World(FakeLLM([]))
    triage = Task.new(
        ANALYST, world.ids, world.clock, objective="triage", role=Role.TRIAGE, idempotency_key="t"
    )
    run = world.stack.executor.submit(ANALYST, triage)
    agent = TenantContext(
        tenant_id="acme",
        actor_id="agent:x",
        actor_kind=ActorKind.AGENT,
        scopes=frozenset({"response:execute"}),
    )
    args = {"host": "ws-042", "reason": "malware"}
    call = gateway_call(
        world, agent, "response.isolate_host", args, run_id=run.id, token=run.fencing_token
    )
    denied = asyncio.run(world.stack.tools.invoke(agent, call))
    assert (denied.result.outcome, denied.result.error_code) == (
        ToolOutcome.DENIED,
        "tool.role_denied",
    )
    no_scope = agent.model_copy(update={"scopes": frozenset()})
    call = gateway_call(
        world, no_scope, "evidence.query", {"query": "x"}, run_id=run.id, token=run.fencing_token
    )
    denied = asyncio.run(world.stack.tools.invoke(no_scope, call))
    assert denied.result.error_code == "tool.scope_denied"
    assert world.stack.backend.executed == {}


def test_other_tenant_cannot_see_or_cancel_the_run():
    world = World(FakeLLM([]))
    other = ANALYST.model_copy(update={"tenant_id": "globex"})
    with pytest.raises(Exception, match="not found"):
        world.stack.agentic.get(other, world.run.run_id)
    with pytest.raises(Exception, match="not found"):
        world.stack.agentic.cancel(other, world.run.run_id, "x")


# --- idempotency ----------------------------------------------------------


def test_write_runs_once_across_a_worker_crash():
    world = World(
        FakeLLM([CallTool("case.add_note", NOTE), CallTool("case.add_note", NOTE), Say("Noted.")]),
        audit=CrashOnFirstWrite,
    )
    with pytest.raises(SimulatedCrash):
        world.work("w1")
    assert len(world.notes()) == 1
    world.clock.advance(LEASE_EXPIRY)
    outcome = world.work("w2")
    assert outcome.state is RunState.SUCCEEDED
    assert len(world.notes()) == 1
    assert world.records()[0].status is ToolStatus.SUCCESS


def test_api_create_is_idempotent():
    world = World(FakeLLM([]))
    again, created = world.stack.agentic.create(
        ANALYST, CreateRunRequest(objective="different text", role=Role.INVESTIGATION), "alert-42"
    )
    assert not created
    assert again.run_id == world.run.run_id


# --- fencing --------------------------------------------------------------


class CancelDuringThinking:
    """The analyst cancels while the model is still answering."""

    def __init__(self, script):
        self.fake = FakeLLM(script)
        self.world = None
        self.requests = self.fake.requests

    async def complete(self, request):
        response = await self.fake.complete(request)
        if len(self.fake.requests) == 2:
            self.world.stack.agentic.cancel(ANALYST, self.world.run.run_id, "analyst took over")
        return response


def test_cancelled_run_cannot_write():
    client = CancelDuringThinking(
        [
            CallTool("evidence.query", {"query": "signin user=alice"}),
            CallTool("case.add_note", NOTE),
            Say("x"),
        ]
    )
    world = World(client)
    client.world = world
    outcome = world.work()
    assert outcome.state is RunState.CANCELLED
    assert outcome.reason == "lost authority"
    assert world.notes() == []
    assert "run.cancelled" in world.actions()


def test_stale_token_rejected_at_the_gateway():
    world = World(FakeLLM([]))
    lease = world.stack.executor.acquire("w1")
    world.stack.agentic.cancel(ANALYST, world.run.run_id, "stop")
    agent = TenantContext(
        tenant_id="acme",
        actor_id="agent:w1",
        actor_kind=ActorKind.AGENT,
        scopes=frozenset({"case:write"}),
    )
    call = gateway_call(
        world, agent, "case.add_note", NOTE, run_id=lease.run_id, token=lease.fencing_token
    )
    with pytest.raises(FencingTokenRejectedError):
        asyncio.run(world.stack.tools.invoke(agent, call))
    assert world.notes() == []


# --- LLM Gateway in the loop ---------------------------------------------


def test_llm_retry_and_redaction_in_the_loop():
    world = World(
        FakeLLM([Fail(UpstreamUnavailableError("503")), Say("Verdict: benign.")]),
        objective="Check alice; analyst pasted password=hunter2 by mistake",
    )
    assert world.work().state is RunState.SUCCEEDED
    assert world.sleeps == [0.5]
    sent = world.client.requests[-1].model_dump_json()
    assert "hunter2" not in sent
    assert "alice" in sent
