"""GovernedDispatcher: the same allow-list, risk ceiling, policy and approval
path the harness uses, for callers outside the agent loop (ADR-0016).

Used by the MCP server: an external agent proposes; the role profile, the
policy engine and human approvals decide; the Tool Gateway (with its own
approval gate) executes. Nothing here can run a tool the loop couldn't.
"""

from dataclasses import dataclass
from enum import StrEnum

from pydantic import JsonValue

from securado.audit.writer import AuditSink
from securado.common.canonical import canonical_json, sha256_hex
from securado.common.clock import Clock
from securado.common.ids import IdFactory, IdPrefix
from securado.common.tenancy import TenantContext
from securado.contracts.approval import ApprovalStatus
from securado.contracts.base import Contract
from securado.contracts.tool_call import RiskClass, ToolCall, ToolOutcome
from securado.executor.interface import Lease
from securado.gateways.llm.client import ToolSpec
from securado.gateways.tool.interface import ToolGateway, ToolInvocation
from securado.harness.approvals import ApprovalService, ProposedAction
from securado.harness.context import RoleProfile
from securado.harness.policy import Decision, PolicyEngine, PolicyInput

_RISK_ORDER = {r: i for i, r in enumerate(RiskClass)}
MAX_TEXT = 2000


class Verdict(StrEnum):
    RAN = "ran"
    DENIED = "denied"
    AWAITING_APPROVAL = "awaiting_approval"
    APPROVAL_REFUSED = "approval_refused"


class DispatchResult(Contract):
    verdict: Verdict
    rule_id: str = ""
    approval_id: str | None = None
    outcome: ToolOutcome | None = None
    output: JsonValue = None
    summary: str = ""
    error_code: str | None = None


@dataclass(frozen=True)
class DispatchDeps:
    tools: ToolGateway
    policy: PolicyEngine
    approvals: ApprovalService
    audit: AuditSink
    ids: IdFactory
    clock: Clock


class GovernedDispatcher:
    def __init__(self, deps: DispatchDeps) -> None:
        self._d = deps

    def visible(self, ctx: TenantContext, profile: RoleProfile) -> list[str]:
        """Tools the role may even propose: allow-listed, registered, under the ceiling."""
        names = []
        for spec in self._d.tools.specs(ctx):
            descriptor = self._d.tools.describe(ctx, spec.name)
            if descriptor is None or not profile.allows_tool(spec.name):
                continue
            if _RISK_ORDER[descriptor.risk_class] <= _RISK_ORDER[profile.risk_ceiling]:
                names.append(spec.name)
        return names

    def specs(self, ctx: TenantContext, profile: RoleProfile) -> list[ToolSpec]:
        allowed = set(self.visible(ctx, profile))
        return [s for s in self._d.tools.specs(ctx) if s.name in allowed]

    async def call(
        self,
        ctx: TenantContext,
        lease: Lease,
        profile: RoleProfile,
        name: str,
        args: dict[str, JsonValue],
    ) -> DispatchResult:
        descriptor = self._d.tools.describe(ctx, name)
        if descriptor is None or name not in self.visible(ctx, profile):
            return DispatchResult(verdict=Verdict.DENIED, rule_id="mcp.tool_not_available")
        decision = self._d.policy.evaluate(
            PolicyInput(
                tenant_id=ctx.tenant_id,
                role=profile.role,
                tool_name=name,
                risk_class=descriptor.risk_class,
                at=self._d.clock.now(),
            )
        )
        self._d.audit.append(
            ctx,
            action="policy.decision",
            payload=decision.model_dump(mode="json") | {"tool": name, "via": "mcp"},
            run_id=lease.run_id,
        )
        if decision.decision is Decision.DENY:
            return DispatchResult(verdict=Verdict.DENIED, rule_id=decision.rule_id)
        approval_id = None
        if decision.decision is Decision.REQUIRE_APPROVAL:
            args_hash = sha256_hex(args)
            _, request = self._d.approvals.open(
                ctx,
                ProposedAction(
                    run_id=lease.run_id,
                    tool_name=name,
                    args_hash=args_hash,
                    risk_class=descriptor.risk_class,
                    idempotency_key=f"{lease.run_id}:{name}:{args_hash}",
                    summary=f"{name} {canonical_json(args)}"[:MAX_TEXT],
                    rationale="Requested by an external agent over MCP",
                ),
                group=decision.approver_group or "",
                required=decision.required_approvals,
            )
            status = self._d.approvals.status_of(request)
            if status is ApprovalStatus.PENDING:
                return DispatchResult(
                    verdict=Verdict.AWAITING_APPROVAL,
                    rule_id=decision.rule_id,
                    approval_id=request.id,
                )
            if status is not ApprovalStatus.APPROVED:
                return DispatchResult(
                    verdict=Verdict.APPROVAL_REFUSED,
                    rule_id=f"approval.{status.value}",
                    approval_id=request.id,
                )
            approval_id = request.id
        call = ToolCall.new(
            ctx,
            self._d.ids,
            self._d.clock,
            run_id=lease.run_id,
            tool_name=name,
            tool_version=descriptor.version,
            args=args,
            args_hash=sha256_hex(args),
            risk_class=descriptor.risk_class,
            idempotency_key=f"{lease.run_id}:mcp:{self._d.ids.new(IdPrefix.TOOL_CALL)}",
            fencing_token=lease.fencing_token,
            approval_id=approval_id,
        )
        return _ran(await self._d.tools.invoke(ctx, call), decision.rule_id, approval_id)


def _ran(invocation: ToolInvocation, rule_id: str, approval_id: str | None) -> DispatchResult:
    result = invocation.result
    return DispatchResult(
        verdict=Verdict.RAN,
        rule_id=rule_id,
        approval_id=approval_id,
        outcome=result.outcome,
        output=result.output,
        summary=invocation.summary,
        error_code=result.error_code,
    )
