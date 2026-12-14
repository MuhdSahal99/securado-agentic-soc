"""RP360 read tools (Phase 7 Batch 3, ADR-0032).

Each tool reads through to RP360 and returns a trimmed, bounded view with an
EvidenceRef, so findings can cite it. Everything returned is untrusted data.

Ground truth stays hidden: for incidents an analyst already closed, RP360
carries the analyst's close code (``source.close``, ``brief.closure``) and the
comparison of a signed verdict against it. Agents never see those fields, so
replay scoring on resolved incidents (Batch 6) stays honest.
"""

from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from typing import Any

from securado.common.canonical import canonical_json, sha256_hex
from securado.common.clock import Clock
from securado.common.ids import IdFactory
from securado.common.tenancy import TenantContext
from securado.contracts.evidence import Completeness, EvidenceRef, Freshness
from securado.contracts.tool_call import ToolCall
from securado.gateways.tool.adapter import AdapterOutput
from securado.riskpulse_client.rp360.client import Rp360Client

MAX_ITEMS = 40
MAX_TEXT = 2000
MAX_QUERY_TEXT = 8000

Json = Any
Fetch = Callable[[Rp360Client, TenantContext, Mapping[str, Any]], Awaitable[Json]]
Shape = Callable[[Json], dict[str, Any]]

HIDDEN_KEYS = frozenset({"close", "closure", "comparison", "verdict", "close_reason", "closed_by"})
"""Analyst ground truth and verdict scoring: never shown to an agent."""


def scrub(value: Json, depth: int = 0) -> Json:
    """Drop hidden keys, clip long strings and long lists, at every depth."""
    if depth > 8:  # noqa: PLR2004
        return None
    if isinstance(value, dict):
        return {k: scrub(v, depth + 1) for k, v in value.items() if k not in HIDDEN_KEYS}
    if isinstance(value, list):
        return [scrub(v, depth + 1) for v in value[:MAX_ITEMS]]
    if isinstance(value, str):
        return value[:MAX_TEXT]
    return value


def incident_view(view: Json) -> dict[str, Any]:
    source = view.get("source") or {}
    rp = view.get("rp360") or {}
    shaped: dict[str, Any] = scrub(
        {
            "incident_id": view.get("id"),
            "state": view.get("state"),
            "version": view.get("version"),
            "episode": view.get("episode"),
            "title": source.get("title"),
            "severity": rp.get("severity_effective")
            or (source.get("severity") or {}).get("normalized"),
            "tier_required": rp.get("tier_required"),
            "rule_name": source.get("rule_name"),
            "tactics": source.get("tactics") or [],
            "occurred_at": source.get("occurred_at"),
            "assignee": rp.get("assignee"),
            "hold_reason": rp.get("hold_reason"),
            "allowed_actions": view.get("allowed_actions") or [],
            "blocked_actions": view.get("blocked_actions") or [],
            "next_step": view.get("next_step"),
        }
    )
    return shaped


def items_view(key: str = "items") -> Shape:
    def shape(body: Json) -> dict[str, Any]:
        items = (body or {}).get(key) or []
        return {
            "items": scrub(items),
            "total": len(items),
            "partial": bool((body or {}).get("partial")),
        }

    return shape


def whole(body: Json) -> dict[str, Any]:
    out = scrub(body)
    return out if isinstance(out, dict) else {"items": out}


def events_view(body: Json) -> dict[str, Any]:
    items = (body or {}).get("items") or []
    recent = items[-MAX_ITEMS:]
    keep = ("seq", "type", "actor_name", "from_state", "to_state", "reason", "effective_at")
    rows = [{k: e.get(k) for k in keep} | {"payload": e.get("payload")} for e in recent]
    return {"items": scrub(rows), "total": len(items)}


def _iid(args: Mapping[str, Any]) -> str:
    return str(args["incident_id"])


async def _incident(c: Rp360Client, ctx: TenantContext, a: Mapping[str, Any]) -> Json:
    return await c.incident(ctx, _iid(a))


def _v3(part: str) -> Fetch:
    async def fetch(c: Rp360Client, ctx: TenantContext, a: Mapping[str, Any]) -> Json:
        return await c.v3_incident(ctx, _iid(a), part)

    return fetch


def _soc(part: str) -> Fetch:
    async def fetch(c: Rp360Client, ctx: TenantContext, a: Mapping[str, Any]) -> Json:
        return await c.incident_part(ctx, _iid(a), part)

    return fetch


async def _summary(c: Rp360Client, ctx: TenantContext, a: Mapping[str, Any]) -> Json:
    return await c.summary(ctx, _iid(a))


async def _entity_search(c: Rp360Client, ctx: TenantContext, a: Mapping[str, Any]) -> Json:
    return await c.entities(ctx, str(a["entity_type"]), str(a["query"]), int(a.get("limit", 10)))


async def _entity_context(c: Rp360Client, ctx: TenantContext, a: Mapping[str, Any]) -> Json:
    return await c.entity_context(ctx, str(a["entity_type"]), str(a["golden_id"]))


async def _pivot(c: Rp360Client, ctx: TenantContext, a: Mapping[str, Any]) -> Json:
    return await c.pivot(
        ctx,
        kind=str(a["kind"]),
        entity_type=str(a["entity_type"]),
        value=str(a["value"]),
        incident_id=_iid(a),
        days=int(a.get("days", 30)),
    )


async def _search(c: Rp360Client, ctx: TenantContext, a: Mapping[str, Any]) -> Json:
    return await c.search(ctx, str(a["query"]), int(a.get("limit", 10)))


async def _knowledge(c: Rp360Client, ctx: TenantContext, a: Mapping[str, Any]) -> Json:
    return await c.get(ctx, "/soc/knowledge/observables", {"q": str(a["query"])})


async def _reference(c: Rp360Client, ctx: TenantContext, _a: Mapping[str, Any]) -> Json:
    return await c.get(ctx, "/soc/reference")


READS: Mapping[str, tuple[Fetch, Shape]] = {
    "rp360.incident.get": (_incident, incident_view),
    "rp360.incident.brief": (_v3("brief"), whole),
    "rp360.incident.summary": (_summary, whole),
    "rp360.incident.observables": (_v3("observables"), items_view()),
    "rp360.incident.timeline": (_v3("timeline"), items_view()),
    "rp360.incident.related": (_v3("related"), whole),
    "rp360.incident.events": (_soc("events"), events_view),
    "rp360.incident.tuning_evidence": (_soc("tuning-evidence"), whole),
    "rp360.entity.search": (_entity_search, items_view()),
    "rp360.entity.context": (_entity_context, whole),
    "rp360.investigate.pivot": (_pivot, whole),
    "rp360.search": (_search, items_view()),
    "rp360.knowledge.observable": (_knowledge, items_view()),
    "rp360.reference": (_reference, whole),
}


@dataclass(frozen=True)
class Rp360ReadAdapter:
    """One RP360 read tool. Every answer is backed by an EvidenceRef."""

    client: Rp360Client
    fetch: Fetch
    shape: Shape
    ids: IdFactory
    clock: Clock

    async def run(self, ctx: TenantContext, call: ToolCall) -> AdapterOutput:
        body = await self.fetch(self.client, ctx, call.args)
        output = self.shape(body)
        summary = f"{call.tool_name}: {_describe(output)}"[:MAX_TEXT]
        target = str(call.args.get("incident_id") or call.args.get("golden_id") or "")
        evidence = EvidenceRef.new(
            ctx,
            self.ids,
            self.clock,
            source=call.tool_name,
            query=canonical_json(call.args)[:MAX_QUERY_TEXT],
            locator=f"rp360://{self.client.config.pipeline_id}/{call.tool_name}/{target}"[:500],
            retrieved_at=self.clock.now(),
            freshness=Freshness.LIVE,
            completeness=Completeness.PARTIAL if output.get("partial") else Completeness.COMPLETE,
            summary=summary,
            content_sha256=sha256_hex(output),
        )
        return AdapterOutput(output=output, summary=summary, evidence=(evidence,))


def _describe(output: Mapping[str, Any]) -> str:
    if "items" in output:
        return f"{output.get('total', len(output['items']))} items"
    if "state" in output:
        return f"state {output['state']}"
    return f"{len(output)} fields"


def build_read_adapters(client: Rp360Client, ids: IdFactory, clock: Clock) -> dict[str, Any]:
    return {
        name: Rp360ReadAdapter(client, fetch, shape, ids, clock)
        for name, (fetch, shape) in READS.items()
    }
