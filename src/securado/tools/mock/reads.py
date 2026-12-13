"""Fixture-backed adapters for read tools, and RiskPulse-backed case reads."""

from dataclasses import dataclass

from securado.common.canonical import canonical_json, sha256_hex
from securado.common.clock import Clock
from securado.common.ids import IdFactory
from securado.common.tenancy import TenantContext
from securado.contracts.evidence import Completeness, EvidenceRef, Freshness
from securado.contracts.tool_call import ToolCall
from securado.gateways.tool.adapter import AdapterOutput
from securado.riskpulse_client.interface import RiskPulseClient
from securado.tools.mock.fixtures import MockFixtures

MAX_QUERY_TEXT = 8000


@dataclass(frozen=True)
class FixtureReadAdapter:
    """Answers from fixtures; every answer is backed by an EvidenceRef."""

    fixtures: MockFixtures
    ids: IdFactory
    clock: Clock

    async def run(self, ctx: TenantContext, call: ToolCall) -> AdapterOutput:
        output = self.fixtures.lookup(ctx, call.tool_name, call.args)
        summary = output.get("summary", "") if isinstance(output, dict) else ""
        evidence = EvidenceRef.new(
            ctx,
            self.ids,
            self.clock,
            source=call.tool_name,
            query=canonical_json(call.args)[:MAX_QUERY_TEXT],
            locator=f"mock://{ctx.tenant_id}/{call.tool_name}/{call.args_hash[:16]}",
            retrieved_at=self.clock.now(),
            freshness=Freshness.LIVE,
            completeness=Completeness.COMPLETE,
            summary=str(summary)[:2000],
            content_sha256=sha256_hex(output),
        )
        return AdapterOutput(output=output, summary=str(summary)[:2000], evidence=(evidence,))


@dataclass(frozen=True)
class CaseGetAdapter:
    riskpulse: RiskPulseClient

    async def run(self, ctx: TenantContext, call: ToolCall) -> AdapterOutput:
        case = await self.riskpulse.get_case(ctx, str(call.args["case_id"]))
        output = {
            "case_id": case.riskpulse_case_id,
            "title": case.title,
            "status": case.status.value,
            "severity": case.severity.value,
            "owner": case.owner,
        }
        return AdapterOutput(output=output, summary=f"case {case.status.value}")


@dataclass(frozen=True)
class CaseTimelineAdapter:
    riskpulse: RiskPulseClient

    async def run(self, ctx: TenantContext, call: ToolCall) -> AdapterOutput:
        notes = await self.riskpulse.list_notes(ctx, str(call.args["case_id"]))
        entries = [
            {"author": n.author, "text": n.text, "at": n.created_at.isoformat()} for n in notes
        ]
        return AdapterOutput(output={"entries": entries}, summary=f"{len(entries)} entries")
