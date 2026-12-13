"""MCP server exposing approved Tool Gateway tools (spec section 8a, ADR-0016).

A caller opens a session with a bearer token (``mcp:connect``) and a role.
The session is a run of its own: a task marked ``driver: mcp`` is submitted
and leased to this session only, so every call has a tenant, a run and a
fencing token, exactly like the agent loop. The caller sees only tools the
role profile allows; each call goes through ``GovernedDispatcher`` (policy,
approvals) and then the Tool Gateway. Calls act as an agent on behalf of
the human caller, who therefore can't approve their own requests.
"""

import json
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from mcp import types
from mcp.server.lowlevel import Server
from pydantic import JsonValue

from securado.audit.writer import AuditSink
from securado.common.clock import Clock
from securado.common.errors import ConfigurationError, PolicyDeniedError, UpstreamUnavailableError
from securado.common.ids import IdFactory
from securado.common.tenancy import ActorKind, TenantContext
from securado.contracts.run import RunState
from securado.contracts.task import Role, Task
from securado.contracts.tool_call import ToolOutcome
from securado.executor.interface import DurableExecutor, Lease
from securado.gateways.agentic.auth import Authenticator
from securado.gateways.mcp.dispatch import GovernedDispatcher, Verdict
from securado.harness.context import RoleProfile
from securado.harness.loop import MCP_DRIVER as DRIVER_MCP
from securado.harness.loop import MCP_DRIVER_KEY as DRIVER_KEY

SCOPE_CONNECT = "mcp:connect"
SERVER_NAME = "securado-tools"


@dataclass(frozen=True)
class McpServerDeps:
    auth: Authenticator
    executor: DurableExecutor
    dispatcher: GovernedDispatcher
    profiles: Mapping[Role, RoleProfile]
    audit: AuditSink
    ids: IdFactory
    clock: Clock
    lease_seconds: int = 300


class McpSession:
    """One authenticated MCP session bound to its own leased run."""

    def __init__(
        self, deps: McpServerDeps, ctx: TenantContext, profile: RoleProfile, lease: Lease
    ) -> None:
        self._d = deps
        self.ctx = ctx
        self.profile = profile
        self.lease = lease

    def close(self) -> None:
        self._d.executor.finish(self.lease, RunState.SUCCEEDED, "mcp session closed")
        self._d.audit.append(
            self.ctx, action="mcp.session.closed", payload={}, run_id=self.lease.run_id
        )

    def server(self) -> Server[Any]:
        server: Server[Any] = Server(SERVER_NAME)
        dispatcher = self._d.dispatcher

        @server.list_tools()  # type: ignore[no-untyped-call,untyped-decorator]
        async def _list() -> list[types.Tool]:
            return [
                types.Tool(name=s.name, description=s.description, inputSchema=dict(s.input_schema))
                for s in dispatcher.specs(self.ctx, self.profile)
            ]

        @server.call_tool(validate_input=False)  # type: ignore[untyped-decorator]
        async def _call(name: str, arguments: dict[str, JsonValue]) -> types.CallToolResult:
            self.lease = self._d.executor.heartbeat(self.lease, self._d.lease_seconds)
            result = await dispatcher.call(self.ctx, self.lease, self.profile, name, arguments)
            body = result.model_dump(mode="json")
            failed = result.verdict is not Verdict.RAN or result.outcome is not ToolOutcome.SUCCESS
            return types.CallToolResult(
                content=[types.TextContent(type="text", text=json.dumps(body))],
                structuredContent=body,
                isError=failed,
            )

        return server


class McpSessions:
    def __init__(self, deps: McpServerDeps) -> None:
        self._d = deps

    def open(
        self, authorization: str | None, role: Role, objective: str, session_key: str
    ) -> McpSession:
        caller = self._d.auth.authenticate(authorization)
        if not caller.has_scope(SCOPE_CONNECT):
            raise PolicyDeniedError(f"missing scope {SCOPE_CONNECT}")
        profile = self._d.profiles.get(role)
        if profile is None:
            raise ConfigurationError(f"no role profile for {role}")
        ctx = TenantContext(
            tenant_id=caller.tenant_id,
            actor_id=caller.actor_id,
            actor_kind=ActorKind.AGENT,
            scopes=profile.scopes,
        )
        task = Task.new(
            ctx,
            self._d.ids,
            self._d.clock,
            objective=objective,
            role=role,
            inputs={DRIVER_KEY: DRIVER_MCP},
            idempotency_key=f"mcp:{session_key}",
        )
        run = self._d.executor.submit(ctx, task)
        lease = self._d.executor.acquire_run(
            ctx, run.id, f"mcp:{session_key}", self._d.lease_seconds
        )
        if lease is None:
            raise UpstreamUnavailableError("could not lease the session run")
        self._d.audit.append(
            ctx, action="mcp.session.opened", payload={"role": role.value}, run_id=run.id
        )
        return McpSession(self._d, ctx, profile, lease)
