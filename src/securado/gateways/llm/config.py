"""LLM Gateway configuration from configs/llm/models.yaml (ADR-0010).

Each tier routes to a primary model and an optional fallback. Every routed
model must have a price, so cost is always known (B-110). Cross-region
inference profiles are refused here as well as in Settings (ADR-0004), except
the one geography profile Settings allows (ADR-0030); ``global.`` never.
"""

from pathlib import Path
from typing import Self

import yaml
from pydantic import Field, ValidationInfo, model_validator

from securado.common.errors import ConfigurationError
from securado.common.settings import model_id_allowed
from securado.contracts.base import Contract
from securado.gateways.llm.client import ModelTier
from securado.harness.budgets import ModelPrice, PriceTable


class TierRoute(Contract):
    primary: str = Field(min_length=1, max_length=200)
    fallback: str | None = Field(default=None, min_length=1, max_length=200)

    def models(self) -> tuple[str, ...]:
        return (self.primary,) if self.fallback is None else (self.primary, self.fallback)


class LLMGatewayConfig(Contract):
    tiers: dict[ModelTier, TierRoute]
    prices: dict[str, ModelPrice]
    timeout_seconds: float = Field(default=60.0, gt=0, le=600)
    max_attempts: int = Field(default=3, ge=1, le=10)
    backoff_base_seconds: float = Field(default=0.5, ge=0, le=30)
    backoff_max_seconds: float = Field(default=8.0, ge=0, le=120)
    requests_per_minute: int = Field(default=120, ge=1, le=100_000)

    @model_validator(mode="after")
    def _check(self, info: ValidationInfo) -> Self:
        geo = (info.context or {}).get("allowed_geo_prefix")
        missing = set(ModelTier) - set(self.tiers)
        if missing:
            raise ValueError(f"tiers missing: {sorted(missing)}")
        for route in self.tiers.values():
            for model in route.models():
                if model not in self.prices:
                    raise ValueError(f"model {model} has no price")
                if not model_id_allowed(model, geo):
                    raise ValueError(f"model {model} is a cross-region inference profile")
        return self

    def price_table(self) -> PriceTable:
        return PriceTable(prices=dict(self.prices))

    def backoff(self, attempt: int) -> float:
        """Delay before retry number ``attempt`` (1-based): capped exponential."""
        return min(self.backoff_max_seconds, self.backoff_base_seconds * float(2 ** (attempt - 1)))


def load_llm_config(path: Path, allowed_geo_prefix: str | None = None) -> LLMGatewayConfig:
    """Load and validate; ``allowed_geo_prefix`` comes from Settings only."""
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
        return LLMGatewayConfig.model_validate(
            raw, context={"allowed_geo_prefix": allowed_geo_prefix}
        )
    except (OSError, yaml.YAMLError, ValueError) as exc:
        raise ConfigurationError(f"invalid LLM config {path.name}: {exc}") from exc
