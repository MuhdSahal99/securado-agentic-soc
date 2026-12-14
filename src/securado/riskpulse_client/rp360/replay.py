"""Closed RP360 incidents for replay, and their analyst labels (ADR-0034).

Only this module and the scorer read the analyst's close code. It never goes
into intake fields, tool output or a prompt.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from securado.common.tenancy import TenantContext
from securado.riskpulse_client.rp360.client import Rp360Client

REPLAY_SOURCE = "rp360_replay"
RP360_CODES = frozenset(
    {
        "true_positive",
        "false_positive",
        "approved_change",
        "verified_no_longer_occurring",
        "duplicate",
        "other",
    }
)
MAX_REPLAY = 200


@dataclass(frozen=True)
class CloseLabel:
    """How the analyst closed the incident in the source system (XSOAR)."""

    code: str
    attribution: str | None = None


def close_label(view: Mapping[str, Any]) -> CloseLabel | None:
    """The analyst's label, or None when the source is open or its code unparsed."""
    close = (view.get("source") or {}).get("close") or {}
    code = str(close.get("code") or "").strip().lower()
    if code not in RP360_CODES:
        return None
    attribution = close.get("attribution")
    return CloseLabel(code, str(attribution) if attribution else None)


async def resolved_rows(client: Rp360Client, ctx: TenantContext, limit: int) -> list[Any]:
    """Resolved incidents, the replay set (at most MAX_REPLAY per call)."""
    params: dict[str, str | int | bool] = {
        "state": "resolved",
        "limit": max(1, min(limit, MAX_REPLAY)),
    }
    body = await client.get(ctx, "/soc/incidents", params)
    items = (body or {}).get("items") or []
    return [row for row in items if isinstance(row, dict) and row.get("id")]
