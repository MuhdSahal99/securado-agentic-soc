"""Pull new RP360 incidents into intake (Phase 7 Batch 5, ADR-0033).

Reads RP360's open, unowned queue (oldest due first) and starts one
rp360_incident run per incident episode. Intake dedupes on the episode, so
polling again never starts a second run. A failure on one incident is
reported and the others still go in.
"""

from dataclasses import dataclass

from securado.common.errors import SecuradoError
from securado.common.tenancy import TenantContext
from securado.orchestrator.intake import IncidentIntake, IntakeService, IntakeView
from securado.riskpulse_client.rp360.client import Rp360Client
from securado.riskpulse_client.rp360.intake import intake_fields

MAX_POLL = 50


@dataclass(frozen=True)
class PollFailure:
    incident_id: str
    error: str


@dataclass(frozen=True)
class PollReport:
    received: tuple[IntakeView, ...] = ()
    failed: tuple[PollFailure, ...] = ()


@dataclass(frozen=True)
class Rp360Poller:
    client: Rp360Client
    intake: IntakeService

    async def poll(self, ctx: TenantContext, *, limit: int = 10) -> PollReport:
        queue = await self.client.queue(ctx, limit=max(1, min(limit, MAX_POLL)))
        received: list[IntakeView] = []
        failed: list[PollFailure] = []
        for row in (queue or {}).get("items") or []:
            incident_id = str(row.get("id") or "")
            try:
                received.append(await self._one(ctx, row))
            except SecuradoError as exc:
                failed.append(PollFailure(incident_id, exc.code))
        return PollReport(tuple(received), tuple(failed))

    async def _one(self, ctx: TenantContext, row: dict[str, object]) -> IntakeView:
        incident_id = str(row["id"])
        brief = await self.client.v3_incident(ctx, incident_id, "brief")
        observables = await self.client.v3_incident(ctx, incident_id, "observables")
        fields = intake_fields(row, brief, observables, self.client.config.pipeline_id)
        return await self.intake.receive(ctx, IncidentIntake(**fields))
