from datetime import UTC, datetime, timedelta
from decimal import Decimal

import pytest

from securado.common.errors import BudgetExceededError, ConfigurationError
from securado.contracts.task import Budget
from securado.harness.budgets import (
    BudgetKind,
    BudgetUsage,
    InMemoryTenantLedger,
    ModelPrice,
    PriceTable,
    TenantLimits,
    exhausted,
    output_token_cap,
    tool_call_allowed,
)

BUDGET = Budget(
    max_steps=5,
    max_tokens=1000,
    max_cost_usd=Decimal("1.00"),
    max_wall_seconds=60,
    max_tool_calls=3,
    max_retries=1,
)


def test_fresh_usage_is_within_budget():
    assert exhausted(BUDGET, BudgetUsage(), 0) is None


@pytest.mark.parametrize(
    ("usage", "elapsed", "kind"),
    [
        (BudgetUsage(steps=5), 0, BudgetKind.STEPS),
        (BudgetUsage(tokens=1000), 0, BudgetKind.TOKENS),
        (BudgetUsage(cost_usd=Decimal("1.00")), 0, BudgetKind.COST),
        (BudgetUsage(), 60, BudgetKind.WALL_TIME),
        (BudgetUsage(retries=2), 0, BudgetKind.RETRIES),
    ],
)
def test_each_limit_stops(usage, elapsed, kind):
    assert exhausted(BUDGET, usage, elapsed) is kind


def test_just_under_every_limit_is_fine():
    usage = BudgetUsage(steps=4, tokens=999, cost_usd=Decimal("0.99"), retries=1)
    assert exhausted(BUDGET, usage, 59.9) is None


def test_tool_calls_and_output_cap():
    assert tool_call_allowed(BUDGET, BudgetUsage(tool_calls=2))
    assert not tool_call_allowed(BUDGET, BudgetUsage(tool_calls=3))
    assert output_token_cap(BUDGET, BudgetUsage(tokens=900), 4096) == 100
    assert output_token_cap(BUDGET, BudgetUsage(tokens=2000), 4096) == 1


def test_charge_accumulates():
    usage = BudgetUsage().charge(steps=1, tokens=10, cost_usd=Decimal("0.1"), tool_calls=2)
    usage = usage.charge(tokens=5, retries=1)
    assert usage == BudgetUsage(
        steps=1, tokens=15, cost_usd=Decimal("0.1"), tool_calls=2, retries=1
    )


def test_price_table():
    table = PriceTable(
        prices={"m": ModelPrice(input_per_mtok=Decimal(3), output_per_mtok=Decimal(15))}
    )
    assert table.cost("m", 1_000_000, 100_000) == Decimal("4.5")
    with pytest.raises(ConfigurationError):
        table.cost("unknown", 1, 1)


def test_tenant_ledger_is_per_tenant_and_per_day():
    day = datetime(2026, 6, 1, 23, tzinfo=UTC)
    ledger = InMemoryTenantLedger(
        {"acme": TenantLimits(max_tokens_per_day=100, max_cost_usd_per_day=Decimal(5))},
        default=TenantLimits(max_tokens_per_day=10, max_cost_usd_per_day=Decimal(1)),
    )
    ledger.charge("acme", day, tokens=100, cost_usd=Decimal("0.5"))
    with pytest.raises(BudgetExceededError):
        ledger.check("acme", day)
    ledger.check("globex", day)
    ledger.check("acme", day + timedelta(hours=2))
    assert ledger.used("globex", day) == BudgetUsage()
    ledger.charge("globex", day, tokens=1, cost_usd=Decimal(1))
    with pytest.raises(BudgetExceededError):
        ledger.check("globex", day)
