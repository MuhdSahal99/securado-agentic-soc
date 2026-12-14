"""Task: a bounded unit of work delegated to one role."""

from decimal import Decimal
from enum import StrEnum
from typing import ClassVar

from pydantic import Field, JsonValue

from securado.common.ids import IdPrefix
from securado.contracts.base import Contract, Envelope, IncidentId, RunId, UtcDatetime


class Role(StrEnum):
    TRIAGE = "triage"
    INVESTIGATION = "investigation"
    VERDICT_VALIDATION = "verdict_validation"
    VERDICT = "verdict"
    """Signs the verdict in RP360 after validation; signing needs an approval (ADR-0032)."""
    COMMUNICATION = "communication"
    ORCHESTRATOR = "orchestrator"
    """Runs a workflow (orchestrator/); never a delegated role, has no tools."""


class Budget(Contract):
    """Hard limits; the harness stops the run when any is hit."""

    max_steps: int = Field(default=20, ge=1, le=500)
    max_tokens: int = Field(default=200_000, ge=1)
    max_cost_usd: Decimal = Field(default=Decimal("2.00"), ge=0)
    max_wall_seconds: int = Field(default=900, ge=1)
    max_tool_calls: int = Field(default=30, ge=0)
    max_retries: int = Field(default=2, ge=0, le=10)


class Task(Envelope):
    ID_PREFIX: ClassVar[IdPrefix] = IdPrefix.TASK

    objective: str = Field(min_length=1, max_length=4000)
    role: Role
    inputs: dict[str, JsonValue] = Field(default_factory=dict)
    budget: Budget = Field(default_factory=Budget)
    deadline: UtcDatetime | None = None
    parent_run_id: RunId | None = None
    incident_id: IncidentId | None = None
    idempotency_key: str = Field(min_length=1, max_length=256)
