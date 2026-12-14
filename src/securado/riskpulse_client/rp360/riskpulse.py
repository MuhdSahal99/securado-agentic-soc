"""RiskPulseClient backed by RP360 (B-601, ADR-0031).

An RP360 SOC incident (``SOC-0005783``) is our RiskPulse case. RP360 field
names and states are mapped here and nowhere else (CLAUDE.md, IDs).
"""

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from securado.common.clock import Clock
from securado.common.errors import ConfigurationError
from securado.common.tenancy import TenantContext
from securado.contracts.case import CaseStatus
from securado.contracts.incident import Severity
from securado.riskpulse_client.interface import CaseNote, RiskPulseCase
from securado.riskpulse_client.rp360.client import Rp360Client

MAX_NOTE = 4000
"""RP360 accepts notes of 1 to 4000 characters."""

_STATUS: Mapping[str, CaseStatus] = {
    "unowned": CaseStatus.OPEN,
    "intake_exception": CaseStatus.OPEN,
    "auto_handled": CaseStatus.OPEN,
    "claimed_by_watcher": CaseStatus.IN_PROGRESS,
    "assigned": CaseStatus.IN_PROGRESS,
    "accepted": CaseStatus.IN_PROGRESS,
    "in_progress": CaseStatus.IN_PROGRESS,
    "on_hold": CaseStatus.IN_PROGRESS,
    "resolved": CaseStatus.RESOLVED,
}

_SEVERITY: Mapping[str, Severity] = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "informational": Severity.INFO,
    "info": Severity.INFO,
}

# Our severity -> RP360 label, for commands that set severity.
RP360_SEVERITY: Mapping[Severity, str] = {
    Severity.CRITICAL: "Critical",
    Severity.HIGH: "High",
    Severity.MEDIUM: "Medium",
    Severity.LOW: "Low",
    Severity.INFO: "Informational",
}


def map_status(state: object) -> CaseStatus:
    return _STATUS.get(str(state), CaseStatus.UNKNOWN)


def map_severity(label: object) -> Severity:
    """Unknown or missing severities map to medium, never silently to info."""
    return _SEVERITY.get(str(label or "").strip().lower(), Severity.MEDIUM)


def parse_time(value: object, fallback: datetime) -> datetime:
    if not isinstance(value, str) or not value:
        return fallback
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return fallback
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def incident_severity(view: Mapping[str, Any]) -> Severity:
    rp = view.get("rp360") or {}
    source = view.get("source") or {}
    label = rp.get("severity_effective") or (source.get("severity") or {}).get("normalized")
    return map_severity(label)


def to_case(view: Mapping[str, Any], now: datetime) -> RiskPulseCase:
    source = view.get("source") or {}
    rp = view.get("rp360") or {}
    title = str(source.get("title") or view.get("id") or "untitled")[:500]
    return RiskPulseCase(
        riskpulse_case_id=str(view["id"]),
        title=title,
        severity=incident_severity(view),
        status=map_status(view.get("state")),
        owner=(str(rp["assignee"]) if rp.get("assignee") else None),
        updated_at=parse_time(source.get("synced_at"), now),
    )


def note_from_event(event: Mapping[str, Any], now: datetime) -> CaseNote | None:
    """A workflow event of type ``note`` as a CaseNote; other events are skipped."""
    if str(event.get("type", "")) != "note":
        return None
    payload = event.get("payload") or {}
    text = str(payload.get("text") or event.get("reason") or "").strip()
    if not text:
        return None
    return CaseNote(
        riskpulse_note_id=f"{event.get('episode', 0)}:{event.get('seq', 0)}",
        author=str(event.get("actor_name") or "unknown")[:200],
        text=text[:20_000],
        created_at=parse_time(event.get("recorded_at"), now),
    )


@dataclass(frozen=True)
class Rp360RiskPulse:
    """RiskPulseClient over RP360. Case creation stays with RP360's own sync."""

    client: Rp360Client
    clock: Clock

    async def create_case(
        self, ctx: TenantContext, *, title: str, severity: Severity, idempotency_key: str
    ) -> RiskPulseCase:
        raise ConfigurationError(
            "RP360 creates SOC incidents from its own source sync; the agent layer cannot"
        )

    async def get_case(self, ctx: TenantContext, riskpulse_case_id: str) -> RiskPulseCase:
        view = await self.client.incident(ctx, riskpulse_case_id)
        return to_case(view, self.clock.now())

    async def list_notes(self, ctx: TenantContext, riskpulse_case_id: str) -> list[CaseNote]:
        body = await self.client.incident_part(ctx, riskpulse_case_id, "events")
        now = self.clock.now()
        notes = (note_from_event(e, now) for e in (body or {}).get("items", []))
        return [n for n in notes if n is not None]

    async def add_note(
        self, ctx: TenantContext, riskpulse_case_id: str, *, text: str, idempotency_key: str
    ) -> CaseNote:
        clipped = text.strip()[:MAX_NOTE] or "(empty note)"
        result = await self.client.command(
            ctx, riskpulse_case_id, "note", {"text": clipped}, idempotency_key=idempotency_key
        )
        event = (result or {}).get("event") or {}
        now = self.clock.now()
        return CaseNote(
            riskpulse_note_id=f"{event.get('episode', 0)}:{event.get('seq', 0)}",
            author=str(event.get("actor_name") or "standalone")[:200],
            text=clipped,
            created_at=parse_time(event.get("recorded_at"), now),
        )
