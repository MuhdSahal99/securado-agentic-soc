"""Mock write tools. They behave like well-built downstream systems: dedupe
on the idempotency key and refuse a fencing token older than one already
seen for the same run (downstream fencing, B-207)."""

from collections.abc import Callable
from dataclasses import dataclass, field

from pydantic import JsonValue

from securado.common.errors import FencingTokenRejectedError, ValidationFailedError
from securado.common.tenancy import TenantContext
from securado.contracts.tool_call import ToolCall
from securado.gateways.tool.adapter import AdapterOutput
from securado.riskpulse_client.interface import RiskPulseClient

FINDING_PREFIX = "[proposed finding]"


@dataclass
class MockActionBackend:
    """Records executed actions per tenant; tests inspect ``executed``."""

    executed: dict[tuple[str, str], tuple[ToolCall, str]] = field(default_factory=dict)
    verified: set[tuple[str, str]] = field(default_factory=set)
    _fences: dict[tuple[str, str], int] = field(default_factory=dict)
    _counter: int = 0

    def execute(self, ctx: TenantContext, call: ToolCall) -> tuple[bool, str]:
        fence_key = (ctx.tenant_id, call.run_id)
        if call.fencing_token < self._fences.get(fence_key, 0):
            raise FencingTokenRejectedError("downstream saw a newer fencing token")
        self._fences[fence_key] = call.fencing_token
        key = (ctx.tenant_id, call.idempotency_key)
        prior = self.executed.get(key)
        if prior is not None:
            if prior[0].args_hash != call.args_hash:
                raise ValidationFailedError("idempotency key reused with different arguments")
            return False, prior[1]
        self._counter += 1
        ref = f"MOCK-{self._counter:06d}"
        self.executed[key] = (call, ref)
        return True, ref

    def mark_verified(self, ctx: TenantContext, action_id: str) -> None:
        self.verified.add((ctx.tenant_id, action_id))


OutputFn = Callable[[ToolCall, str], dict[str, JsonValue]]


def _action_output(call: ToolCall, ref: str) -> dict[str, JsonValue]:
    return {"accepted": True, "detail": f"{call.tool_name} accepted as {ref}"}


@dataclass(frozen=True)
class RecordingWriteAdapter:
    backend: MockActionBackend
    output_fn: OutputFn = _action_output

    async def run(self, ctx: TenantContext, call: ToolCall) -> AdapterOutput:
        _, ref = self.backend.execute(ctx, call)
        return AdapterOutput(output=self.output_fn(call, ref), summary=f"{call.tool_name} done")


@dataclass(frozen=True)
class VerifyOutcomeAdapter:
    backend: MockActionBackend

    async def run(self, ctx: TenantContext, call: ToolCall) -> AdapterOutput:
        action_id = str(call.args["action_id"])
        ok = (ctx.tenant_id, action_id) in self.backend.verified
        detail = "outcome confirmed" if ok else "no confirmation yet"
        return AdapterOutput(output={"verified": ok, "detail": detail}, summary=detail)


@dataclass(frozen=True)
class CaseNoteAdapter:
    """case.add_note and case.propose_finding. RiskPulse owns the case."""

    riskpulse: RiskPulseClient

    async def run(self, ctx: TenantContext, call: ToolCall) -> AdapterOutput:
        args = call.args
        text = str(args.get("text", ""))
        if call.tool_name == "case.propose_finding":
            evidence = ", ".join(str(e) for e in args["evidence_ids"])  # type: ignore[union-attr]
            text = (
                f"{FINDING_PREFIX} {args['statement']} "
                f"(confidence {args['confidence']}; evidence {evidence})"
            )
        note = await self.riskpulse.add_note(
            ctx, str(args["case_id"]), text=text, idempotency_key=call.idempotency_key
        )
        return AdapterOutput(output={"note_id": note.riskpulse_note_id}, summary="note added")
