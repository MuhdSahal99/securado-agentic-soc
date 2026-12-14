"""In-memory RiskPulse mock. Tenant-scoped and idempotent, like the real API
should be. Another tenant's case looks exactly like a missing one."""

from dataclasses import dataclass, field

from pydantic import BaseModel

from securado.common.clock import Clock
from securado.common.errors import NotFoundError, ValidationFailedError
from securado.common.tenancy import TenantContext
from securado.contracts.case import CaseStatus
from securado.contracts.incident import Severity
from securado.riskpulse_client.interface import CaseNote, RiskPulseCase


@dataclass
class _Stored:
    case: RiskPulseCase
    notes: list[CaseNote] = field(default_factory=list)


class MockRiskPulse:
    def __init__(self, clock: Clock) -> None:
        self._clock = clock
        self._cases: dict[tuple[str, str], _Stored] = {}
        self._idem: dict[tuple[str, str], tuple[str, BaseModel]] = {}
        self._counter = 0
        self._failures: list[Exception] = []
        self._outage: Exception | None = None

    def fail_next(self, error: Exception) -> None:
        """Make the next call raise ``error`` (outage and timeout drills)."""
        self._failures.append(error)

    def go_down(self, error: Exception) -> None:
        """Make every call raise ``error`` until ``come_back`` (outage drills)."""
        self._outage = error

    def come_back(self) -> None:
        self._outage = None

    def _maybe_fail(self) -> None:
        if self._outage is not None:
            raise self._outage
        if self._failures:
            raise self._failures.pop(0)

    def _next_id(self, prefix: str) -> str:
        self._counter += 1
        return f"{prefix}-{self._counter:06d}"

    def _replay(self, ctx: TenantContext, key: str, fingerprint: str) -> BaseModel | None:
        seen = self._idem.get((ctx.tenant_id, key))
        if seen is None:
            return None
        if seen[0] != fingerprint:
            raise ValidationFailedError("idempotency key reused with different input")
        return seen[1]

    def _stored(self, ctx: TenantContext, case_id: str) -> _Stored:
        stored = self._cases.get((ctx.tenant_id, case_id))
        if stored is None:
            raise NotFoundError("case not found", details={"riskpulse_case_id": case_id})
        return stored

    async def create_case(
        self, ctx: TenantContext, *, title: str, severity: Severity, idempotency_key: str
    ) -> RiskPulseCase:
        self._maybe_fail()
        fingerprint = f"create:{title}:{severity}"
        if (prior := self._replay(ctx, idempotency_key, fingerprint)) is not None:
            return RiskPulseCase.model_validate(prior)
        case = RiskPulseCase(
            riskpulse_case_id=self._next_id("RP"),
            title=title,
            severity=severity,
            status=CaseStatus.OPEN,
            updated_at=self._clock.now(),
        )
        self._cases[(ctx.tenant_id, case.riskpulse_case_id)] = _Stored(case)
        self._idem[(ctx.tenant_id, idempotency_key)] = (fingerprint, case)
        return case

    async def get_case(self, ctx: TenantContext, riskpulse_case_id: str) -> RiskPulseCase:
        self._maybe_fail()
        return self._stored(ctx, riskpulse_case_id).case

    async def list_notes(self, ctx: TenantContext, riskpulse_case_id: str) -> list[CaseNote]:
        self._maybe_fail()
        return list(self._stored(ctx, riskpulse_case_id).notes)

    async def add_note(
        self, ctx: TenantContext, riskpulse_case_id: str, *, text: str, idempotency_key: str
    ) -> CaseNote:
        self._maybe_fail()
        stored = self._stored(ctx, riskpulse_case_id)
        fingerprint = f"note:{riskpulse_case_id}:{text}"
        if (prior := self._replay(ctx, idempotency_key, fingerprint)) is not None:
            return CaseNote.model_validate(prior)
        now = self._clock.now()
        note = CaseNote(
            riskpulse_note_id=self._next_id("RPN"),
            author=ctx.actor_id,
            text=text,
            created_at=now,
        )
        stored.notes.append(note)
        stored.case = RiskPulseCase.model_validate(
            stored.case.model_dump() | {"note_count": len(stored.notes), "updated_at": now}
        )
        self._idem[(ctx.tenant_id, idempotency_key)] = (fingerprint, note)
        return note
