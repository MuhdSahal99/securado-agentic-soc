"""RegistryToolGateway: the only way a tool runs (spec section 8, ADR-0009).

Per call, in order: tenant check, run lookup and fencing check, manifest and
version match, role and scope authz, input schema, rate limit, approval
gate (ADR-0014), then (writes only) the idempotency reservation. The
adapter runs under the manifest's timeout; its output is size-limited,
schema-checked and normalized into a ToolResult. Every call is audited as ``tool.gateway``.

Problems the model can fix (bad args, unknown tool, missing role) come back
as DENIED results. Tenant and fencing violations raise, so a stale or
foreign worker stops at once.
"""

import asyncio
from collections.abc import Mapping
from dataclasses import dataclass

from securado.approvals.gate import ApprovalGate
from securado.audit.writer import AuditSink
from securado.common.canonical import canonical_json
from securado.common.clock import Clock
from securado.common.errors import (
    ConfigurationError,
    FencingTokenRejectedError,
    SecuradoError,
    TenantIsolationError,
)
from securado.common.ids import IdFactory
from securado.common.tenancy import TenantContext
from securado.contracts.task import Role
from securado.contracts.tool_call import ToolCall, ToolOutcome, ToolResult
from securado.executor.interface import DurableExecutor
from securado.gateways.llm.client import ToolSpec
from securado.gateways.tool.adapter import AdapterOutput, ToolAdapter
from securado.gateways.tool.idempotency import IdempotencyStore
from securado.gateways.tool.interface import ToolDescriptor, ToolInvocation
from securado.gateways.tool.ratelimit import RateLimiter
from securado.gateways.tool.registry import ToolManifest, ToolRegistry, schema_errors

UNKNOWN_TOOL = "tool.unknown"
VERSION_MISMATCH = "tool.version_mismatch"
RISK_MISMATCH = "tool.risk_mismatch"
ROLE_DENIED = "tool.role_denied"
SCOPE_DENIED = "tool.scope_denied"
INPUT_INVALID = "tool.input_invalid"
OUTPUT_INVALID = "tool.output_invalid"
RATE_LIMITED = "tool.rate_limited"
TIMEOUT = "tool.timeout"
INTERNAL = "tool.internal_error"


@dataclass(frozen=True)
class ToolGatewayDeps:
    registry: ToolRegistry
    adapters: Mapping[str, ToolAdapter]
    executor: DurableExecutor
    idempotency: IdempotencyStore
    limiter: RateLimiter
    audit: AuditSink
    clock: Clock
    ids: IdFactory
    approvals: ApprovalGate


class RegistryToolGateway:
    def __init__(self, deps: ToolGatewayDeps) -> None:
        unknown = sorted(set(deps.adapters) - set(deps.registry.names()))
        if unknown:
            raise ConfigurationError(f"adapters without a manifest: {', '.join(unknown)}")
        self._d = deps

    def _manifest(self, name: str) -> ToolManifest | None:
        manifest = self._d.registry.get(name)
        return manifest if manifest is not None and name in self._d.adapters else None

    def describe(self, ctx: TenantContext, name: str) -> ToolDescriptor | None:
        manifest = self._manifest(name)
        return None if manifest is None else manifest.descriptor()

    def specs(self, ctx: TenantContext) -> tuple[ToolSpec, ...]:
        found = (self._manifest(n) for n in self._d.registry.names())
        return tuple(m.descriptor().spec for m in found if m is not None)

    async def invoke(self, ctx: TenantContext, call: ToolCall) -> ToolInvocation:
        ctx.require_tenant(call.tenant_id)
        record = self._d.executor.get(ctx, call.run_id)
        record.run.check_fencing(call.fencing_token)
        manifest = self._manifest(call.tool_name)
        refused = self._precheck(ctx, call, record.task.role, manifest)
        if refused is not None or manifest is None:
            return self._finish(ctx, call, refused or self._deny(ctx, call, UNKNOWN_TOOL))
        if not manifest.is_write:
            return self._finish(ctx, call, await self._execute(ctx, call, manifest))
        invocation = await self._write(ctx, call, manifest)
        if not invocation.result.retryable:
            self._d.approvals.executed(ctx, call, invocation.result.outcome)
        return invocation

    def _precheck(
        self, ctx: TenantContext, call: ToolCall, role: Role, manifest: ToolManifest | None
    ) -> ToolInvocation | None:
        """Everything that refuses a call before it runs, in order."""
        if manifest is None:
            return self._deny(ctx, call, UNKNOWN_TOOL)
        problem = _authorize(ctx, role, manifest, call)
        if problem is not None:
            return self._deny(ctx, call, problem)
        errors = schema_errors(manifest.input_schema, call.args)
        if errors:
            return self._fail(ctx, call, ToolOutcome.DENIED, INPUT_INVALID, {"errors": errors})
        if not self._d.limiter.allow(ctx.tenant_id, call.tool_name, manifest.rate_limit_per_minute):
            return self._fail(ctx, call, ToolOutcome.ERROR, RATE_LIMITED, retryable=True)
        gate = self._d.approvals.check(ctx, call)
        return None if gate is None else self._deny(ctx, call, gate)

    def _deny(self, ctx: TenantContext, call: ToolCall, code: str) -> ToolInvocation:
        return self._fail(ctx, call, ToolOutcome.DENIED, code)

    async def _write(
        self, ctx: TenantContext, call: ToolCall, manifest: ToolManifest
    ) -> ToolInvocation:
        # B-117: the same write with the same args in the same run runs once,
        # even if a crash replay gives it a new tool-use id.
        keys = (call.idempotency_key, f"{call.run_id}:{call.tool_name}:{call.args_hash}")
        replay = self._d.idempotency.begin(ctx.tenant_id, keys, call.args_hash)
        if replay is not None:
            return self._finish(ctx, call, replay, replayed=True)
        try:
            invocation = await self._execute(ctx, call, manifest)
        except BaseException:
            self._d.idempotency.abandon(ctx.tenant_id, keys)
            raise
        if invocation.result.retryable:
            self._d.idempotency.abandon(ctx.tenant_id, keys)
        else:
            self._d.idempotency.complete(ctx.tenant_id, keys, invocation)
        return self._finish(ctx, call, invocation)

    async def _execute(
        self, ctx: TenantContext, call: ToolCall, manifest: ToolManifest
    ) -> ToolInvocation:
        adapter = self._d.adapters[call.tool_name]
        started = self._d.clock.monotonic()
        try:
            async with asyncio.timeout(manifest.timeout_seconds):
                raw = await adapter.run(ctx, call)
        except (TenantIsolationError, FencingTokenRejectedError):
            raise
        except TimeoutError:
            return self._fail(ctx, call, ToolOutcome.TIMEOUT, TIMEOUT, retryable=True)
        except SecuradoError as exc:
            return self._fail(ctx, call, ToolOutcome.ERROR, exc.code, retryable=exc.retryable)
        except Exception:
            return self._fail(ctx, call, ToolOutcome.ERROR, INTERNAL)
        latency = max(0, int((self._d.clock.monotonic() - started) * 1000))
        return self._normalize(ctx, call, manifest, raw, latency)

    def _normalize(
        self,
        ctx: TenantContext,
        call: ToolCall,
        manifest: ToolManifest,
        raw: AdapterOutput,
        latency_ms: int,
    ) -> ToolInvocation:
        for evidence in raw.evidence:
            ctx.require_tenant(evidence.tenant_id)
        size = len(canonical_json(raw.output).encode())
        if size > manifest.max_output_bytes:
            result = self._result(
                ctx,
                call,
                ToolOutcome.SUCCESS,
                latency_ms=latency_ms,
                output={"truncated": True, "size_bytes": size},
                output_truncated=True,
            )
            return ToolInvocation(result=result, summary=raw.summary, evidence=raw.evidence)
        errors = schema_errors(manifest.output_schema, raw.output)
        if errors:
            return self._fail(ctx, call, ToolOutcome.ERROR, OUTPUT_INVALID, {"errors": errors})
        result = self._result(
            ctx, call, ToolOutcome.SUCCESS, latency_ms=latency_ms, output=raw.output
        )
        return ToolInvocation(result=result, summary=raw.summary, evidence=raw.evidence)

    def _result(
        self, ctx: TenantContext, call: ToolCall, outcome: ToolOutcome, **fields: object
    ) -> ToolResult:
        fields.setdefault("latency_ms", 0)
        return ToolResult.new(
            ctx, self._d.ids, self._d.clock, tool_call_id=call.id, outcome=outcome, **fields
        )

    def _fail(
        self,
        ctx: TenantContext,
        call: ToolCall,
        outcome: ToolOutcome,
        code: str,
        output: dict[str, object] | None = None,
        *,
        retryable: bool = False,
    ) -> ToolInvocation:
        result = self._result(
            ctx, call, outcome, error_code=code, retryable=retryable, output=output
        )
        return ToolInvocation(result=result, summary=f"{call.tool_name} failed: {code}")

    def _finish(
        self,
        ctx: TenantContext,
        call: ToolCall,
        invocation: ToolInvocation,
        *,
        replayed: bool = False,
    ) -> ToolInvocation:
        result = invocation.result
        self._d.audit.append(
            ctx,
            action="tool.gateway",
            payload={
                "call_id": call.id,
                "tool": call.tool_name,
                "version": call.tool_version,
                "args_hash": call.args_hash,
                "outcome": result.outcome.value,
                "error_code": result.error_code,
                "replayed": replayed,
                "approval_id": call.approval_id,
            },
            run_id=call.run_id,
        )
        return invocation


def _authorize(
    ctx: TenantContext, role: Role, manifest: ToolManifest, call: ToolCall
) -> str | None:
    if call.tool_version != manifest.version:
        return VERSION_MISMATCH
    if call.risk_class is not manifest.risk_class:
        return RISK_MISMATCH
    if role not in manifest.allowed_roles:
        return ROLE_DENIED
    if not manifest.required_scopes <= ctx.scopes:
        return SCOPE_DENIED
    return None
