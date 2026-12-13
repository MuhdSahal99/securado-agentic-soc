"""Fake Tool Gateway behind the real ToolGateway protocol.

Like the real gateway, it checks tenant and the run's fencing token before
doing anything, so tests exercise the same guard rails.
"""

from collections.abc import Callable
from decimal import Decimal

from securado.contracts.evidence import Completeness, EvidenceRef, Freshness
from securado.contracts.tool_call import RiskClass, ToolOutcome, ToolResult
from securado.gateways.llm.client import ToolSpec
from securado.gateways.llm.fake import FAKE_MODEL
from securado.gateways.tool.interface import ToolDescriptor, ToolInvocation
from securado.harness.budgets import ModelPrice, PriceTable

PRICES = PriceTable(
    prices={FAKE_MODEL: ModelPrice(input_per_mtok=Decimal(3), output_per_mtok=Decimal(15))}
)


def descriptor(name, risk):
    spec = ToolSpec(name=name, description=f"{name} tool", input_schema={"type": "object"})
    return ToolDescriptor(spec=spec, version="1.0.0", risk_class=risk)


TOOLS = {
    d.spec.name: d
    for d in (
        descriptor("evidence.query", RiskClass.READ),
        descriptor("user.context", RiskClass.READ),
        descriptor("ml.score", RiskClass.READ),
        descriptor("case.add_note", RiskClass.LOW_WRITE),
        descriptor("response.disable_account", RiskClass.HIGH_WRITE),
        descriptor("response.isolate_host", RiskClass.DESTRUCTIVE),
    )
}


class FakeToolGateway:
    def __init__(self, executor, ids, clock, on_invoke: Callable | None = None) -> None:
        self._executor = executor
        self._ids = ids
        self._clock = clock
        self._on_invoke = on_invoke
        self.calls = []

    def describe(self, ctx, name):
        return TOOLS.get(name)

    def specs(self, ctx):
        return tuple(d.spec for d in TOOLS.values())

    async def invoke(self, ctx, call):
        ctx.require_tenant(call.tenant_id)
        self._executor.get(ctx, call.run_id).run.check_fencing(call.fencing_token)
        self.calls.append(call)
        if self._on_invoke is not None:
            self._on_invoke(ctx, call)
        evidence = ()
        if call.risk_class is RiskClass.READ:
            evidence = (
                EvidenceRef.new(
                    ctx,
                    self._ids,
                    self._clock,
                    source=call.tool_name,
                    query=str(call.args),
                    locator=f"fake://{call.id}",
                    retrieved_at=self._clock.now(),
                    freshness=Freshness.LIVE,
                    completeness=Completeness.COMPLETE,
                    summary=f"result for {call.args}",
                ),
            )
        result = ToolResult.new(
            ctx,
            self._ids,
            self._clock,
            tool_call_id=call.id,
            outcome=ToolOutcome.SUCCESS,
            latency_ms=5,
        )
        return ToolInvocation(result=result, summary=f"{call.tool_name} ok", evidence=evidence)
