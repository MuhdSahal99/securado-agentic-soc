"""MCP client for allow-listed external servers (spec section 8, ADR-0017).

An external MCP tool reaches the harness only as a normal Tool Gateway
tool: a reviewed manifest in configs/tools names it, and an entry in
configs/mcp/servers.yaml binds that manifest to one remote tool on one
allow-listed server, pinned to the sha256 of the remote input schema.
Remote tools that are not bound are never exposed, and a bound tool whose
schema changed is refused at startup (no dynamic discovery).

The adapter here runs behind the Tool Gateway, so authz, input schema,
rate limit, approvals, idempotency, output size and output schema checks
all apply. Everything the remote server returns is untrusted data.
"""

import json
from collections.abc import Mapping
from contextlib import AbstractAsyncContextManager
from pathlib import Path
from typing import Protocol

import yaml
from mcp import types
from pydantic import Field, JsonValue

from securado.common.canonical import sha256_hex
from securado.common.errors import (
    ConfigurationError,
    PolicyDeniedError,
    TerminalError,
)
from securado.common.tenancy import TenantContext
from securado.contracts.base import Contract
from securado.contracts.evidence import MAX_SUMMARY
from securado.contracts.tool_call import TOOL_NAME_PATTERN, ToolCall
from securado.gateways.tool.adapter import AdapterOutput, ToolAdapter
from securado.gateways.tool.registry import ToolRegistry

SERVER_NAME_PATTERN = r"^[a-z][a-z0-9_-]{1,62}$"


class RemoteToolError(TerminalError):
    code = "mcp.remote_error"


class ToolBinding(Contract):
    tool: str = Field(pattern=TOOL_NAME_PATTERN, max_length=100)
    remote_name: str = Field(min_length=1, max_length=200)
    input_schema_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")


class ExternalServer(Contract):
    name: str = Field(pattern=SERVER_NAME_PATTERN)
    tenants: frozenset[str] = Field(min_length=1)
    tools: tuple[ToolBinding, ...] = Field(min_length=1)


class McpAllowList(Contract):
    servers: tuple[ExternalServer, ...] = ()

    def bindings(self) -> dict[str, tuple[ExternalServer, ToolBinding]]:
        found: dict[str, tuple[ExternalServer, ToolBinding]] = {}
        for server in self.servers:
            for binding in server.tools:
                if binding.tool in found:
                    raise ConfigurationError(f"tool {binding.tool} bound twice")
                found[binding.tool] = (server, binding)
        return found


def load_allow_list(path: Path) -> McpAllowList:
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        allow = McpAllowList.model_validate(raw)
    except (OSError, yaml.YAMLError, ValueError) as exc:
        raise ConfigurationError(f"invalid MCP allow-list {path.name}: {exc}") from exc
    allow.bindings()
    return allow


class RemoteSession(Protocol):
    """The part of ``mcp.ClientSession`` this module uses."""

    async def list_tools(self) -> types.ListToolsResult: ...

    async def call_tool(
        self,
        name: str,
        arguments: dict[str, object] | None = None,
        *,
        meta: dict[str, object] | None = None,
    ) -> types.CallToolResult: ...


class McpConnector(Protocol):
    """Opens a session to an allow-listed server by name (stdio or HTTP)."""

    def connect(self, server: str) -> AbstractAsyncContextManager[RemoteSession]: ...


def schema_digest(schema: Mapping[str, JsonValue]) -> str:
    return sha256_hex(dict(schema))


def binding_problems(
    server: ExternalServer, registry: ToolRegistry, listed: types.ListToolsResult
) -> list[str]:
    """Why ``server``'s bindings can't be trusted as listed; empty if fine."""
    remote = {tool.name: tool for tool in listed.tools}
    problems: list[str] = []
    for binding in server.tools:
        if registry.get(binding.tool) is None:
            problems.append(f"{binding.tool}: no reviewed manifest")
        found = remote.get(binding.remote_name)
        if found is None:
            problems.append(f"{binding.tool}: {server.name} has no tool {binding.remote_name}")
        elif schema_digest(found.inputSchema) != binding.input_schema_sha256:
            problems.append(f"{binding.tool}: remote input schema changed")
    return problems


async def verify_allow_list(
    allow: McpAllowList, registry: ToolRegistry, connector: McpConnector
) -> None:
    """Startup check: every binding matches a manifest and the pinned schema."""
    problems: list[str] = []
    for server in allow.servers:
        async with connector.connect(server.name) as session:
            problems += binding_problems(server, registry, await session.list_tools())
    if problems:
        raise ConfigurationError("MCP allow-list rejected: " + "; ".join(problems))


def _output(result: types.CallToolResult) -> tuple[JsonValue, str]:
    text = " ".join(c.text for c in result.content if isinstance(c, types.TextContent))
    if result.structuredContent is not None:
        return result.structuredContent, text
    try:
        parsed: JsonValue = json.loads(text)
    except ValueError:
        parsed = {"text": text}
    return parsed, text


class McpToolAdapter:
    """Runs one bound remote tool. Only the Tool Gateway calls it."""

    def __init__(
        self, server: ExternalServer, binding: ToolBinding, connector: McpConnector
    ) -> None:
        self._server, self._binding, self._connector = server, binding, connector

    async def run(self, ctx: TenantContext, call: ToolCall) -> AdapterOutput:
        if ctx.tenant_id not in self._server.tenants:
            raise PolicyDeniedError(f"{self._server.name} is not allowed for this tenant")
        meta: dict[str, object] = {
            "tenant_id": ctx.tenant_id,
            "idempotency_key": call.idempotency_key,
            "fencing_token": call.fencing_token,
        }
        async with self._connector.connect(self._server.name) as session:
            result = await session.call_tool(self._binding.remote_name, dict(call.args), meta=meta)
        output, text = _output(result)
        if result.isError:
            raise RemoteToolError(f"{self._server.name} reported an error")
        summary = f"{self._server.name}:{self._binding.remote_name} (untrusted): {text}"
        return AdapterOutput(output=output, summary=summary[:MAX_SUMMARY])


def build_mcp_adapters(allow: McpAllowList, connector: McpConnector) -> dict[str, ToolAdapter]:
    return {
        tool: McpToolAdapter(server, binding, connector)
        for tool, (server, binding) in allow.bindings().items()
    }
