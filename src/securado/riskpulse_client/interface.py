"""RiskPulse client interface, in our own normalized terms.

RiskPulse owns case truth. These types are read-through views; the harness
never stores them as authoritative state. Every call is tenant-scoped, and
every write carries an idempotency key.
"""

from typing import Protocol

from pydantic import Field

from securado.common.tenancy import TenantContext
from securado.contracts.base import Contract, ExternalRef, UtcDatetime
from securado.contracts.case import CaseStatus
from securado.contracts.incident import Severity


class RiskPulseCase(Contract):
    riskpulse_case_id: ExternalRef
    title: str = Field(min_length=1, max_length=500)
    severity: Severity
    status: CaseStatus
    owner: str | None = None
    note_count: int = Field(default=0, ge=0)
    updated_at: UtcDatetime


class CaseNote(Contract):
    """Note text is untrusted data, whoever wrote it."""

    riskpulse_note_id: ExternalRef
    author: str = Field(min_length=1, max_length=200)
    text: str = Field(min_length=1, max_length=20_000)
    created_at: UtcDatetime


class RiskPulseClient(Protocol):
    async def create_case(
        self, ctx: TenantContext, *, title: str, severity: Severity, idempotency_key: str
    ) -> RiskPulseCase: ...

    async def get_case(self, ctx: TenantContext, riskpulse_case_id: str) -> RiskPulseCase: ...

    async def list_notes(self, ctx: TenantContext, riskpulse_case_id: str) -> list[CaseNote]: ...

    async def add_note(
        self, ctx: TenantContext, riskpulse_case_id: str, *, text: str, idempotency_key: str
    ) -> CaseNote: ...
