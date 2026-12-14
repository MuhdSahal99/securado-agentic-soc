"""RP360 operations used by the agent layer (ADR-0031).

RiskPulse (here: RP360) owns case truth. These methods read through to it and
send commands to it; nothing they return is stored as authoritative state.
Every method takes the caller's TenantContext and refuses any tenant other
than the one mapped to the RP360 pipeline. Every id that ends up in a URL
path is checked against a strict pattern first, because ids can come from
model-proposed tool arguments.

Incident commands need ``expected_version`` and an ``Idempotency-Key``.
``command`` reads the current version, sends the command with the key
``<our key>:v<version>``, and on ``version_conflict`` reads again and retries,
a bounded number of times. Retrying our call with the same key and an
unchanged incident replays RP360's stored answer; if the incident moved on
in between, the replay meets ``illegal_transition`` or a new version, which
the caller sees as a visible failure, never a silent double write.
"""

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from pydantic import JsonValue

from securado.common.errors import TenantIsolationError, ValidationFailedError
from securado.common.tenancy import TenantContext
from securado.riskpulse_client.rp360.http import Rp360Http, Rp360VersionConflictError

MAX_VERSION_RETRIES = 3
_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")
ENTITY_TYPE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")

Json = Any


def safe_id(value: object, what: str = "id") -> str:
    """An id that is safe to put in a URL path segment."""
    text = str(value)
    if not _ID.match(text):
        raise ValidationFailedError(f"invalid RP360 {what}", details={"value": text[:100]})
    return text


def safe_entity_type(value: object) -> str:
    text = str(value)
    if not ENTITY_TYPE.match(text):
        raise ValidationFailedError("invalid RP360 entity type", details={"value": text[:64]})
    return text


@dataclass(frozen=True)
class Rp360Config:
    tenant_id: str
    """Our tenant id. Only this tenant may use this client."""
    pipeline_id: str
    """The RP360 pipeline (tenant) it maps to."""


@dataclass(frozen=True)
class Rp360Client:
    http: Rp360Http
    config: Rp360Config

    def _check(self, ctx: TenantContext) -> None:
        if ctx.tenant_id != self.config.tenant_id:
            raise TenantIsolationError(
                "tenant is not mapped to this RP360 pipeline",
                details={"tenant_id": ctx.tenant_id},
            )

    # --- reads ---------------------------------------------------------------

    async def get(
        self, ctx: TenantContext, path: str, params: Mapping[str, str | int | bool] | None = None
    ) -> Json:
        self._check(ctx)
        return await self.http.get(path, params)

    async def incident(self, ctx: TenantContext, incident_id: str) -> Json:
        return await self.get(ctx, f"/soc/incidents/{safe_id(incident_id, 'incident id')}")

    async def queue(
        self, ctx: TenantContext, *, limit: int = 20, severity: str | None = None
    ) -> Json:
        params: dict[str, str | int | bool] = {"open": True, "unowned": True, "limit": limit}
        params["sort"] = "due"
        if severity:
            params["severity"] = severity
        return await self.get(ctx, "/soc/incidents", params)

    async def incident_part(self, ctx: TenantContext, incident_id: str, part: str) -> Json:
        """``/soc/incidents/{id}/{part}`` (events, clocks, mentions, verdicts ...)."""
        return await self.get(
            ctx, f"/soc/incidents/{safe_id(incident_id, 'incident id')}/{safe_id(part, 'part')}"
        )

    async def v3_incident(self, ctx: TenantContext, incident_id: str, part: str) -> Json:
        """``/v3/incidents/{id}/{part}`` (brief, observables, timeline, related)."""
        return await self.get(
            ctx, f"/v3/incidents/{safe_id(incident_id, 'incident id')}/{safe_id(part, 'part')}"
        )

    async def summary(self, ctx: TenantContext, incident_id: str) -> Json:
        return await self.get(ctx, f"/v3/investigate/{safe_id(incident_id, 'incident id')}/summary")

    async def entities(self, ctx: TenantContext, entity_type: str, query: str, limit: int) -> Json:
        return await self.get(
            ctx, "/entities", {"type": safe_entity_type(entity_type), "q": query, "limit": limit}
        )

    async def entity_context(self, ctx: TenantContext, entity_type: str, golden_id: str) -> Json:
        kind, gid = safe_entity_type(entity_type), safe_id(golden_id, "golden id")
        return await self.get(ctx, f"/v3/entities/{kind}/{gid}/context")

    async def pivot(
        self,
        ctx: TenantContext,
        *,
        kind: str,
        entity_type: str,
        value: str,
        incident_id: str,
        days: int,
    ) -> Json:
        params: dict[str, str | int | bool] = {
            "kind": safe_id(kind, "pivot kind"),
            "type": safe_entity_type(entity_type),
            "value": value,
            "incident": safe_id(incident_id, "incident id"),
            "days": days,
        }
        return await self.get(ctx, "/v3/investigate/pivot", params)

    async def search(self, ctx: TenantContext, query: str, limit: int) -> Json:
        return await self.get(ctx, "/search", {"q": query, "limit": limit})

    # --- writes --------------------------------------------------------------

    async def command(
        self,
        ctx: TenantContext,
        incident_id: str,
        action: str,
        body: Mapping[str, JsonValue],
        *,
        idempotency_key: str,
    ) -> Json:
        """POST ``/soc/incidents/{id}/{action}`` with the current version."""
        iid = safe_id(incident_id, "incident id")
        path = f"/soc/incidents/{iid}/{safe_id(action, 'action')}"
        last: Rp360VersionConflictError | None = None
        for _ in range(MAX_VERSION_RETRIES):
            view = await self.incident(ctx, iid)
            version = int(view["version"])
            try:
                return await self.http.write(
                    "POST",
                    path,
                    {**body, "expected_version": version},
                    idempotency_key=f"{idempotency_key}:v{version}",
                )
            except Rp360VersionConflictError as exc:
                last = exc
        assert last is not None  # noqa: S101 (loop ran at least once)
        raise last

    async def write(
        self,
        ctx: TenantContext,
        method: str,
        path: str,
        body: Mapping[str, JsonValue] | None,
        *,
        idempotency_key: str | None,
        params: Mapping[str, str | int | bool] | None = None,
    ) -> Json:
        """A non-incident-command write (observable verdicts, reports ...)."""
        self._check(ctx)
        return await self.http.write(
            method, path, body, idempotency_key=idempotency_key, params=params
        )
