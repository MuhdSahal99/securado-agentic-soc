"""Budgets: per-run limits from the Task's Budget, and per-tenant daily limits.

Usage is plain data (``BudgetUsage``) stored in the run checkpoint, so limits
survive a crash and resume. Hitting any limit is a hard stop with an explicit
reason. Cost is Decimal, priced per model from a configured table; an unknown
model fails closed instead of being counted as free.
"""

import threading
from datetime import date, datetime
from decimal import Decimal
from enum import StrEnum
from typing import Protocol

from pydantic import Field

from securado.common.errors import BudgetExceededError, ConfigurationError
from securado.contracts.base import Contract
from securado.contracts.task import Budget

_PER_MILLION = Decimal(1_000_000)


class BudgetKind(StrEnum):
    STEPS = "steps"
    TOKENS = "tokens"
    COST = "cost"
    WALL_TIME = "wall_time"
    TOOL_CALLS = "tool_calls"
    RETRIES = "retries"


class BudgetUsage(Contract):
    steps: int = Field(default=0, ge=0)
    tokens: int = Field(default=0, ge=0)
    cost_usd: Decimal = Field(default=Decimal(0), ge=0)
    tool_calls: int = Field(default=0, ge=0)
    retries: int = Field(default=0, ge=0)

    def charge(
        self,
        *,
        steps: int = 0,
        tokens: int = 0,
        cost_usd: Decimal = Decimal(0),
        tool_calls: int = 0,
        retries: int = 0,
    ) -> "BudgetUsage":
        return BudgetUsage(
            steps=self.steps + steps,
            tokens=self.tokens + tokens,
            cost_usd=self.cost_usd + cost_usd,
            tool_calls=self.tool_calls + tool_calls,
            retries=self.retries + retries,
        )


def exhausted(budget: Budget, usage: BudgetUsage, elapsed_seconds: float) -> BudgetKind | None:
    """The first limit that is used up, or None. Checked before every model call."""
    checks = (
        (BudgetKind.WALL_TIME, elapsed_seconds >= budget.max_wall_seconds),
        (BudgetKind.STEPS, usage.steps >= budget.max_steps),
        (BudgetKind.TOKENS, usage.tokens >= budget.max_tokens),
        (BudgetKind.COST, usage.cost_usd >= budget.max_cost_usd),
        (BudgetKind.RETRIES, usage.retries > budget.max_retries),
    )
    return next((kind for kind, hit in checks if hit), None)


def tool_call_allowed(budget: Budget, usage: BudgetUsage) -> bool:
    return usage.tool_calls < budget.max_tool_calls


def output_token_cap(budget: Budget, usage: BudgetUsage, requested: int) -> int:
    """Never ask the model for more output tokens than the run has left."""
    return max(1, min(requested, budget.max_tokens - usage.tokens))


class ModelPrice(Contract):
    input_per_mtok: Decimal = Field(ge=0)
    output_per_mtok: Decimal = Field(ge=0)


class PriceTable(Contract):
    prices: dict[str, ModelPrice]

    def cost(self, model: str, input_tokens: int, output_tokens: int) -> Decimal:
        price = self.prices.get(model)
        if price is None:
            raise ConfigurationError(f"no price configured for model {model!r}")
        return (
            price.input_per_mtok * input_tokens + price.output_per_mtok * output_tokens
        ) / _PER_MILLION


class TenantLimits(Contract):
    max_tokens_per_day: int = Field(ge=1)
    max_cost_usd_per_day: Decimal = Field(ge=0)


class TenantLedger(Protocol):
    def check(self, tenant_id: str, at: datetime) -> None: ...

    def charge(self, tenant_id: str, at: datetime, *, tokens: int, cost_usd: Decimal) -> None: ...


class InMemoryTenantLedger:
    """Per-tenant, per-UTC-day usage. Postgres/Redis version: backlog B-108."""

    def __init__(self, limits: dict[str, TenantLimits], default: TenantLimits) -> None:
        self._limits = limits
        self._default = default
        self._used: dict[tuple[str, date], BudgetUsage] = {}
        self._lock = threading.Lock()

    def _limit(self, tenant_id: str) -> TenantLimits:
        return self._limits.get(tenant_id, self._default)

    def check(self, tenant_id: str, at: datetime) -> None:
        """Raise before work starts if the tenant's day is already used up."""
        with self._lock:
            used = self._used.get((tenant_id, at.date()), BudgetUsage())
            limit = self._limit(tenant_id)
            if used.tokens >= limit.max_tokens_per_day or (
                used.cost_usd >= limit.max_cost_usd_per_day
            ):
                raise BudgetExceededError(
                    "tenant daily budget exhausted", details={"tenant_id": tenant_id}
                )

    def charge(self, tenant_id: str, at: datetime, *, tokens: int, cost_usd: Decimal) -> None:
        with self._lock:
            key = (tenant_id, at.date())
            self._used[key] = self._used.get(key, BudgetUsage()).charge(
                tokens=tokens, cost_usd=cost_usd
            )

    def used(self, tenant_id: str, at: datetime) -> BudgetUsage:
        with self._lock:
            return self._used.get((tenant_id, at.date()), BudgetUsage())
