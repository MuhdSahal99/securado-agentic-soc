"""CaseRef: a pointer to a RiskPulse case. RiskPulse owns the case truth.

We keep only the external id and a snapshot of status/owner as observed, so
the harness can route work. Never treat the snapshot as authoritative.
"""

from enum import StrEnum
from typing import ClassVar

from pydantic import Field

from securado.common.ids import IdPrefix
from securado.contracts.base import Envelope, ExternalRef, UtcDatetime


class CaseStatus(StrEnum):
    """Our normalized view; riskpulse_client/ maps RiskPulse values onto it."""

    OPEN = "open"
    IN_PROGRESS = "in_progress"
    RESOLVED = "resolved"
    CLOSED = "closed"
    UNKNOWN = "unknown"


class CaseRef(Envelope):
    ID_PREFIX: ClassVar[IdPrefix] = IdPrefix.CASE_REF

    riskpulse_case_id: ExternalRef
    status: CaseStatus = CaseStatus.UNKNOWN
    owner: str | None = Field(default=None, max_length=200)
    observed_at: UtcDatetime
