"""MCP server: a real MCP client session against approved tools, through
policy, approvals and the Tool Gateway."""

import asyncio
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from mcp.shared.memory import create_connected_server_and_client_session

from securado.common.clock import FrozenClock
from securado.common.errors import PolicyDeniedError, UnauthenticatedError, ValidationFailedError
from securado.common.ids import SequentialIdFactory
from securado.common.tenancy import ActorKind, TenantContext
from securado.contracts.approval import Vote
from securado.contracts.run import RunState
from securado.contracts.task import Role
from securado.gateways.agentic.auth import StaticTokenAuthenticator, token_digest
from securado.gateways.llm.fake import FakeLLM
from securado.harness.tracing import in_memory_tracer
from securado.runtime.local import build_local_stack

ROOT = Path(__file__).resolve().parents[2]
ISOLATE = {"host": "ws-042", "reason": "Beacon to known C2"}


def human(name, *scopes):
    return TenantContext(
        tenant_id="acme", actor_id=name, actor_kind=ActorKind.HUMAN, scopes=frozenset(scopes)
    )


DECIDE = ("approvals:decide", "approver:soc-l3")
TOKENS = {"t-client": human("analyst-1", "mcp:connect", *DECIDE), "t-nompc": human("viewer")}


class World:
    def __init__(self):
        self.clock = FrozenClock(datetime(2026, 6, 1, 8, tzinfo=UTC))
        tracer, _ = in_memory_tracer()

        async def sleep(_s):
            return None

        self.stack = build_local_stack(
            ROOT,
            client=FakeLLM([]),
            ids=SequentialIdFactory(),
            clock=self.clock,
            tracer=tracer,
            sleep=sleep,
        )
        auth = StaticTokenAuthenticator({token_digest(t): c for t, c in TOKENS.items()})
        self.sessions = self.stack.mcp_sessions(auth)
        self.session = self.sessions.open(
            "Bearer t-client", Role.INVESTIGATION, "Assist analyst", "s1"
        )

    def mcp(self, *calls):
        """Run (name, args) calls in one MCP client session; return structured results."""

        async def go():
            async with create_connected_server_and_client_session(self.session.server()) as client:
                listed = await client.list_tools()
                results = [await client.call_tool(name, args) for name, args in calls]
                return [t.name for t in listed.tools], results

        return asyncio.run(go())

    def approve(self, approval_id, *names):
        for name in names:
            self.stack.approvals.decide(human(name, *DECIDE), approval_id, Vote.APPROVE)


@pytest.fixture
def world():
    return World()


def test_lists_only_the_role_profiles_tools(world):
    names, _ = world.mcp()
    assert "evidence.query" in names
    assert "response.isolate_host" in names
    assert "notify.send" not in names
    assert "ticket.create" not in names


def test_read_tool_runs_through_the_gateway(world):
    _, (result,) = world.mcp(("asset.context", {"host": "ws-042"}))
    assert not result.isError
    body = result.structuredContent
    assert (body["verdict"], body["outcome"]) == ("ran", "success")
    assert body["output"]["criticality"] == "high"
    assert "tool.gateway" in [e.action for e in world.stack.audit.read(world.session.ctx)]


def test_destructive_call_waits_for_two_humans_then_runs_once(world):
    _, (first,) = world.mcp(("response.isolate_host", ISOLATE))
    assert first.isError
    assert first.structuredContent["verdict"] == "awaiting_approval"
    approval_id = first.structuredContent["approval_id"]
    assert world.stack.backend.executed == {}
    world.approve(approval_id, "lead-1")
    _, (still,) = world.mcp(("response.isolate_host", ISOLATE))
    assert still.structuredContent["verdict"] == "awaiting_approval"
    world.approve(approval_id, "lead-2")
    _, (ran, again) = world.mcp(
        ("response.isolate_host", ISOLATE), ("response.isolate_host", ISOLATE)
    )
    assert ran.structuredContent["verdict"] == "ran"
    assert ran.structuredContent["outcome"] == "success"
    assert again.structuredContent["outcome"] == "success"
    assert len(world.stack.backend.executed) == 1


def test_changed_arguments_need_a_new_approval(world):
    _, (first,) = world.mcp(("response.isolate_host", ISOLATE))
    world.approve(first.structuredContent["approval_id"], "lead-1", "lead-2")
    other = {"host": "dc-01", "reason": "Beacon to known C2"}
    _, (result,) = world.mcp(("response.isolate_host", other))
    assert result.structuredContent["verdict"] == "awaiting_approval"
    assert result.structuredContent["approval_id"] != first.structuredContent["approval_id"]
    assert world.stack.backend.executed == {}


def test_caller_cannot_approve_their_own_request(world):
    _, (first,) = world.mcp(("response.isolate_host", ISOLATE))
    with pytest.raises(ValidationFailedError):
        world.approve(first.structuredContent["approval_id"], "analyst-1")


def test_tool_outside_profile_is_denied(world):
    _, (result,) = world.mcp(("notify.send", {"channel": "soc-oncall", "message": "hi"}))
    assert result.isError
    assert result.structuredContent["rule_id"] == "mcp.tool_not_available"


def test_session_needs_token_and_scope(world):
    with pytest.raises(UnauthenticatedError):
        world.sessions.open(None, Role.INVESTIGATION, "x", "s2")
    with pytest.raises(PolicyDeniedError):
        world.sessions.open("Bearer t-nompc", Role.INVESTIGATION, "x", "s3")


def test_harness_worker_cannot_take_over_a_lost_session(world):
    world.clock.advance(timedelta(seconds=301))
    outcome = asyncio.run(world.stack.harness.run_once("w1"))
    assert (outcome.state, outcome.reason) == (RunState.FAILED, "mcp session lost")


def test_close_finishes_the_session_run(world):
    world.session.close()
    run = world.stack.executor.get(world.session.ctx, world.session.lease.run_id).run
    assert run.state is RunState.SUCCEEDED
