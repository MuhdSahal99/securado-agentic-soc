"""Envelope: the fields every contract carries.

Every contract is immutable, rejects unknown fields, has a prefixed ULID id,
a tenant_id, a schema_version and a UTC created_at.
"""

from collections.abc import Callable
from typing import Annotated, ClassVar, Self

from pydantic import AfterValidator, AwareDatetime, BaseModel, ConfigDict, Field, field_validator

from securado.common.clock import Clock, ensure_utc
from securado.common.ids import IdFactory, IdPrefix, parse_id
from securado.common.tenancy import TENANT_ID_PATTERN, TenantContext

UtcDatetime = Annotated[AwareDatetime, AfterValidator(ensure_utc)]


def _id_check(prefix: IdPrefix) -> Callable[[str], str]:
    def check(value: str) -> str:
        parse_id(value, prefix)
        return value

    return check


RunId = Annotated[str, AfterValidator(_id_check(IdPrefix.RUN))]
EvidenceId = Annotated[str, AfterValidator(_id_check(IdPrefix.EVIDENCE))]
IncidentId = Annotated[str, AfterValidator(_id_check(IdPrefix.INCIDENT))]
TaskId = Annotated[str, AfterValidator(_id_check(IdPrefix.TASK))]
ApprovalId = Annotated[str, AfterValidator(_id_check(IdPrefix.APPROVAL))]
ActionId = Annotated[str, AfterValidator(_id_check(IdPrefix.ACTION))]
ToolCallId = Annotated[str, AfterValidator(_id_check(IdPrefix.TOOL_CALL))]
CheckpointId = Annotated[str, AfterValidator(_id_check(IdPrefix.CHECKPOINT))]
Sha256Hex = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
ExternalRef = Annotated[str, Field(min_length=1, max_length=200)]
"""Opaque id owned by another system (e.g. RiskPulse). Never parsed."""


class Contract(BaseModel):
    """Base for immutable value objects nested inside envelopes."""

    model_config = ConfigDict(frozen=True, extra="forbid")


class Envelope(Contract):
    ID_PREFIX: ClassVar[IdPrefix]
    SCHEMA_VERSION: ClassVar[int] = 1

    id: str
    tenant_id: str = Field(pattern=TENANT_ID_PATTERN)
    schema_version: int = Field(default=1, ge=1)
    created_at: UtcDatetime

    @field_validator("id")
    @classmethod
    def _check_id(cls, value: str) -> str:
        parse_id(value, cls.ID_PREFIX)
        return value

    @field_validator("schema_version")
    @classmethod
    def _check_version(cls, value: int) -> int:
        if value > cls.SCHEMA_VERSION:
            raise ValueError(f"schema_version {value} is newer than supported {cls.SCHEMA_VERSION}")
        return value

    def evolve(self, **changes: object) -> Self:
        """Return a re-validated copy (model_copy would skip validation)."""
        return self.model_validate({**self.model_dump(), **changes})

    @classmethod
    def new(cls, ctx: TenantContext, ids: IdFactory, clock: Clock, **fields: object) -> Self:
        """Create a record with id, tenant and time taken from injected sources."""
        return cls(
            id=ids.new(cls.ID_PREFIX),
            tenant_id=ctx.tenant_id,
            schema_version=cls.SCHEMA_VERSION,
            created_at=clock.now(),
            **fields,
        )


def same_tenant(*records: Envelope) -> bool:
    return len({r.tenant_id for r in records}) <= 1
