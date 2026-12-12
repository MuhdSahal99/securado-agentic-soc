"""ActionRecord: one response action, with separate requested / approved /
executed / verified stamps, each with its own actor and time.

An agent can request but never approve: approval comes from a human, or from
the policy engine (system actor) for auto-allowed risk classes.
"""

from typing import ClassVar, Self

from pydantic import Field, model_validator

from securado.common.ids import IdPrefix
from securado.common.tenancy import ActorKind
from securado.contracts.base import ApprovalId, Contract, Envelope, RunId, Sha256Hex, UtcDatetime
from securado.contracts.tool_call import TOOL_NAME_PATTERN, RiskClass, ToolOutcome

NEEDS_HUMAN = frozenset({RiskClass.HIGH_WRITE, RiskClass.DESTRUCTIVE})


class Stamp(Contract):
    actor_id: str = Field(min_length=1, max_length=200)
    actor_kind: ActorKind
    at: UtcDatetime


class ActionRecord(Envelope):
    ID_PREFIX: ClassVar[IdPrefix] = IdPrefix.ACTION

    run_id: RunId
    tool_name: str = Field(pattern=TOOL_NAME_PATTERN, max_length=100)
    args_hash: Sha256Hex
    risk_class: RiskClass
    idempotency_key: str = Field(min_length=1, max_length=256)
    requested: Stamp
    approved: Stamp | None = None
    approval_id: ApprovalId | None = None
    executed: Stamp | None = None
    execution_outcome: ToolOutcome | None = None
    verified: Stamp | None = None
    verification_note: str = Field(default="", max_length=2000)

    @model_validator(mode="after")
    def _check_stages(self) -> Self:
        stages = [self.requested, self.approved, self.executed, self.verified]
        seen_gap = False
        for stamp in stages:
            if stamp is None:
                seen_gap = True
            elif seen_gap:
                raise ValueError("stages must be filled in order")
        times = [s.at for s in stages if s is not None]
        if times != sorted(times):
            raise ValueError("stage timestamps must not go backwards")
        if self.approved is not None:
            self._check_approval(self.approved)
        if (self.executed is None) != (self.execution_outcome is None):
            raise ValueError("executed and execution_outcome go together")
        return self

    def _check_approval(self, approved: Stamp) -> None:
        if approved.actor_kind is ActorKind.AGENT:
            raise ValueError("an agent cannot approve an action")
        if self.risk_class in NEEDS_HUMAN and (
            approved.actor_kind is not ActorKind.HUMAN or self.approval_id is None
        ):
            raise ValueError(f"{self.risk_class} actions need a human approval request")
