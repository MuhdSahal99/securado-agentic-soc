"""AuditEvent: one link in a per-tenant, append-only hash chain.

The hash itself is computed by audit/hashing.py (Batch 5); this contract only
fixes the shape and the genesis rule.
"""

from typing import ClassVar, Self

from pydantic import Field, model_validator

from securado.common.ids import IdPrefix
from securado.common.tenancy import ActorKind
from securado.contracts.base import Envelope, RunId, Sha256Hex


class AuditEvent(Envelope):
    ID_PREFIX: ClassVar[IdPrefix] = IdPrefix.AUDIT

    seq: int = Field(ge=0)
    actor_id: str = Field(min_length=1, max_length=200)
    actor_kind: ActorKind
    run_id: RunId | None = None
    action: str = Field(pattern=r"^[a-z][a-z0-9_.]*$", max_length=100)
    payload_sha256: Sha256Hex
    prev_hash: Sha256Hex | None
    hash: Sha256Hex

    @model_validator(mode="after")
    def _check_genesis(self) -> Self:
        if (self.seq == 0) != (self.prev_hash is None):
            raise ValueError("only seq 0 has no prev_hash, and it must have none")
        return self
