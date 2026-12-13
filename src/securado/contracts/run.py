"""Run: execution state of a task, with a legal-transition state machine.

Every transition bumps the fencing token, so a worker holding an old token
loses mutation authority (cancelled or superseded runs can't write).
"""

from collections.abc import Mapping
from datetime import datetime
from decimal import Decimal
from enum import StrEnum
from typing import ClassVar, Self

from pydantic import Field

from securado.common.errors import FencingTokenRejectedError, TerminalError
from securado.common.ids import IdPrefix
from securado.contracts.base import CheckpointId, Envelope, TaskId, UtcDatetime


class RunState(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    WAITING_APPROVAL = "waiting_approval"
    WAITING_CHILDREN = "waiting_children"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    CANCELLED = "cancelled"
    SUPERSEDED = "superseded"


_S = RunState
TERMINAL_STATES = frozenset({_S.SUCCEEDED, _S.FAILED, _S.CANCELLED, _S.SUPERSEDED})
_STOP = frozenset({_S.FAILED, _S.CANCELLED, _S.SUPERSEDED})
TRANSITIONS: Mapping[RunState, frozenset[RunState]] = {
    _S.QUEUED: _STOP | {_S.RUNNING},
    _S.RUNNING: _STOP | {_S.QUEUED, _S.WAITING_APPROVAL, _S.WAITING_CHILDREN, _S.SUCCEEDED},
    _S.WAITING_APPROVAL: _STOP | {_S.RUNNING, _S.QUEUED},
    _S.WAITING_CHILDREN: _STOP | {_S.QUEUED},
    **{state: frozenset() for state in TERMINAL_STATES},
}


class InvalidTransitionError(TerminalError):
    code = "invalid_transition"


def can_transition(current: RunState, target: RunState) -> bool:
    return target in TRANSITIONS[current]


class Run(Envelope):
    ID_PREFIX: ClassVar[IdPrefix] = IdPrefix.RUN

    task_id: TaskId
    state: RunState = RunState.QUEUED
    state_reason: str | None = Field(default=None, max_length=500)
    fencing_token: int = Field(default=0, ge=0)
    checkpoint_id: CheckpointId | None = None
    steps: int = Field(default=0, ge=0)
    tokens: int = Field(default=0, ge=0)
    cost_usd: Decimal = Field(default=Decimal(0), ge=0)
    updated_at: UtcDatetime | None = None

    @property
    def is_terminal(self) -> bool:
        return self.state in TERMINAL_STATES

    def transition(self, target: RunState, *, at: datetime, reason: str | None = None) -> Self:
        if not can_transition(self.state, target):
            raise InvalidTransitionError(
                f"illegal run transition {self.state} -> {target}",
                details={"run_id": self.id, "from": self.state, "to": target},
            )
        return self.evolve(
            state=target,
            state_reason=reason,
            fencing_token=self.fencing_token + 1,
            updated_at=at,
        )

    def check_fencing(self, token: int) -> None:
        """Reject writes from a stale holder or after the run has ended."""
        if token != self.fencing_token or self.is_terminal:
            raise FencingTokenRejectedError(
                "stale fencing token or run already ended",
                details={"run_id": self.id, "presented": str(token), "state": self.state},
            )

    def record_usage(
        self, *, steps: int = 0, tokens: int = 0, cost_usd: Decimal = Decimal(0)
    ) -> Self:
        if self.state is not RunState.RUNNING:
            raise InvalidTransitionError(f"cannot record usage while {self.state}")
        return self.evolve(
            steps=self.steps + steps,
            tokens=self.tokens + tokens,
            cost_usd=self.cost_usd + cost_usd,
        )
