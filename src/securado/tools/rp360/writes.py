"""RP360 write tools (Phase 7 Batch 4, ADR-0032).

Every write reaches RP360 with our call's idempotency key, so a retried tool
call replays RP360's stored answer instead of acting twice. The policy engine
decides which of these may run, and which wait for a human approval: the
risk class of each comes from configs/tools/rp360.yaml, never from here.
"""

from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from typing import Any

from pydantic import JsonValue

from securado.common.errors import ValidationFailedError
from securado.common.tenancy import TenantContext
from securado.contracts.tool_call import ToolCall
from securado.gateways.tool.adapter import AdapterOutput
from securado.riskpulse_client.rp360.client import Rp360Client, safe_id
from securado.tools.rp360.reads import incident_view, scrub

MAX_NOTE = 4000
REPORT_SECTIONS = ("summary", "analysis", "recommendations")

Json = Any
Run = Callable[[Rp360Client, TenantContext, ToolCall], Awaitable[dict[str, Any]]]


def _iid(call: ToolCall) -> str:
    return str(call.args["incident_id"])


def _after_command(result: Json) -> dict[str, Any]:
    event = (result or {}).get("event") or {}
    return {
        "incident": incident_view((result or {}).get("incident") or {}),
        "event_type": event.get("type"),
        "replayed": bool((result or {}).get("replayed")),
    }


def _body(call: ToolCall, *fields: str) -> dict[str, JsonValue]:
    return {f: call.args[f] for f in fields if f in call.args}


def command(action: str, *fields: str, fixed: Mapping[str, JsonValue] | None = None) -> Run:
    """An incident command: version and key handled by Rp360Client.command."""

    async def run(c: Rp360Client, ctx: TenantContext, call: ToolCall) -> dict[str, Any]:
        body = {**(fixed or {}), **_body(call, *fields)}
        result = await c.command(
            ctx, _iid(call), action, body, idempotency_key=call.idempotency_key
        )
        return _after_command(result)

    return run


async def _note(c: Rp360Client, ctx: TenantContext, call: ToolCall) -> dict[str, Any]:
    text = str(call.args["text"]).strip()[:MAX_NOTE]
    result = await c.command(
        ctx, _iid(call), "note", {"text": text}, idempotency_key=call.idempotency_key
    )
    return _after_command(result)


async def _verdict(c: Rp360Client, ctx: TenantContext, call: ToolCall) -> dict[str, Any]:
    body = _body(call, "code", "reason", "remediation_state", "systemic_fp")
    code = str(call.args["code"])
    attribution = call.args.get("attribution")
    if code in {"true_positive", "false_positive"}:
        if attribution not in {"client", "soc"}:
            raise ValidationFailedError("attribution client|soc is required for TP and FP")
        body["attribution"] = attribution
    if code == "false_positive" and "systemic_fp" not in body:
        raise ValidationFailedError("systemic_fp is required for false_positive")
    result = await c.command(ctx, _iid(call), "verdict", body, idempotency_key=call.idempotency_key)
    out = _after_command(result)
    verdict = (result or {}).get("verdict") or {}
    # The comparison with the analyst's close code is scoring data: not returned.
    out["verdict_id"] = verdict.get("id")
    out["code"] = verdict.get("code", code)
    return out


async def _observable_verdict(c: Rp360Client, ctx: TenantContext, call: ToolCall) -> dict[str, Any]:
    body = _body(call, "kind", "value", "verdict", "ioc", "note")
    params = {"incident": safe_id(_iid(call), "incident id")}
    await c.write(ctx, "PUT", "/v3/observables/verdict", body, idempotency_key=None, params=params)
    return {"recorded": True, "kind": body["kind"], "verdict": body["verdict"]}


async def _escalate(c: Rp360Client, ctx: TenantContext, call: ToolCall) -> dict[str, Any]:
    path = f"/soc/incidents/{safe_id(_iid(call), 'incident id')}/escalations"
    result = await c.write(
        ctx, "POST", path, _body(call, "reason"), idempotency_key=call.idempotency_key
    )
    escalation = (result or {}).get("escalation") or {}
    return {"escalation_id": escalation.get("id"), "state": escalation.get("state")}


async def _response(c: Rp360Client, ctx: TenantContext, call: ToolCall) -> dict[str, Any]:
    path = f"/soc/incidents/{safe_id(_iid(call), 'incident id')}/response-actions"
    body = _body(
        call, "action_type", "targets", "rationale", "impact", "client_verification_required"
    )
    result = await c.write(ctx, "POST", path, body, idempotency_key=call.idempotency_key)
    action = (result or {}).get("action") or {}
    return {"action_id": action.get("id"), "state": action.get("state")}


async def _report(c: Rp360Client, ctx: TenantContext, call: ToolCall) -> dict[str, Any]:
    """Create (or reuse) the incident's draft report, fill it, then validate it.

    Steps are keyed from our call's key, so a retried call reuses the draft.
    """
    iid = safe_id(_iid(call), "incident id")
    key = call.idempotency_key
    existing = await c.get(ctx, f"/soc/incidents/{iid}/reports")
    drafts = [r for r in (existing or {}).get("reports", []) if r.get("state") == "draft"]
    if drafts:
        report = drafts[0]
    else:
        body = {"visibility": str(call.args.get("visibility", "internal"))}
        created = await c.write(
            ctx, "POST", f"/soc/incidents/{iid}/reports", body, idempotency_key=f"{key}:create"
        )
        report = (created or {}).get("report") or {}
    rid = safe_id(report.get("id"), "report id")
    await c.write(ctx, "POST", f"/soc/reports/{rid}/autofill", None, idempotency_key=None)
    sections: dict[str, JsonValue] = {
        s: str(call.args[s])[:MAX_NOTE] for s in REPORT_SECTIONS if call.args.get(s)
    }
    await c.write(
        ctx,
        "PATCH",
        f"/soc/reports/{rid}/draft",
        {"sections": sections},
        idempotency_key=f"{key}:draft",
    )
    checked = await c.write(ctx, "POST", f"/soc/reports/{rid}/validate", None, idempotency_key=None)
    return {
        "report_id": rid,
        "valid": bool((checked or {}).get("ok", False)),
        "missing": scrub((checked or {}).get("missing") or []),
    }


async def _report_submit(c: Rp360Client, ctx: TenantContext, call: ToolCall) -> dict[str, Any]:
    rid = safe_id(call.args["report_id"], "report id")
    result = await c.write(
        ctx, "POST", f"/soc/reports/{rid}/submit", {}, idempotency_key=call.idempotency_key
    )
    report = (result or {}).get("report") or {}
    return {"report_id": rid, "state": report.get("state")}


WRITES: Mapping[str, Run] = {
    "rp360.incident.claim": command("claim", fixed={"kind": "self"}),
    "rp360.incident.start": command("start"),
    "rp360.incident.note": _note,
    "rp360.incident.severity": command("severity", "severity", "reason"),
    "rp360.incident.hold": command("hold", "hold_reason", "reason"),
    "rp360.incident.release_hold": command("release-hold"),
    "rp360.incident.triage_complete": command("triage-complete", "decision", "severity_confirmed"),
    "rp360.incident.verdict": _verdict,
    "rp360.observable.verdict": _observable_verdict,
    "rp360.escalation.open": _escalate,
    "rp360.response.request": _response,
    "rp360.report.draft": _report,
    "rp360.report.submit": _report_submit,
}


@dataclass(frozen=True)
class Rp360WriteAdapter:
    client: Rp360Client
    action: Run

    async def run(self, ctx: TenantContext, call: ToolCall) -> AdapterOutput:
        output = await self.action(self.client, ctx, call)
        return AdapterOutput(output=output, summary=f"{call.tool_name} done")


def build_write_adapters(client: Rp360Client) -> dict[str, Any]:
    return {name: Rp360WriteAdapter(client, run) for name, run in WRITES.items()}
