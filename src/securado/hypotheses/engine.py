"""Hypothesis Engine (spec section 7): competing starting hypotheses for an incident.

Hypotheses are PROPOSALS for investigation to test with evidence, never
findings. The real engine and its contract are open (backlog B-003); the
Phase 5 stub picks reviewed seed hypotheses by alert source from
``configs/hypotheses/seeds.yaml``. It never reads the alert's free text, so
untrusted alert content cannot shape what is proposed.
"""

from pathlib import Path
from typing import Protocol

import yaml
from pydantic import Field

from securado.common.clock import Clock
from securado.common.errors import ConfigurationError
from securado.common.ids import IdFactory
from securado.common.tenancy import TenantContext
from securado.contracts.base import Contract
from securado.contracts.hypothesis import Hypothesis
from securado.contracts.incident import Incident

MAX_SEEDS = 5


class SeedHypothesis(Contract):
    statement: str = Field(min_length=1, max_length=4000)
    confidence: float = Field(ge=0.0, le=1.0)


class SeedFamily(Contract):
    name: str = Field(pattern=r"^[a-z][a-z0-9_]{0,62}$")
    sources: frozenset[str] = Field(min_length=1)
    hypotheses: tuple[SeedHypothesis, ...] = Field(min_length=2, max_length=MAX_SEEDS)


class SeedConfig(Contract):
    version: str = Field(pattern=r"^\d+\.\d+\.\d+$")
    seeds: tuple[SeedFamily, ...] = ()
    default: tuple[SeedHypothesis, ...] = Field(min_length=2, max_length=MAX_SEEDS)

    def for_source(self, source: str) -> tuple[SeedHypothesis, ...]:
        family = next((f for f in self.seeds if source in f.sources), None)
        return family.hypotheses if family is not None else self.default


class HypothesisEngine(Protocol):
    def propose(self, ctx: TenantContext, incident: Incident) -> list[Hypothesis]: ...


class StubHypothesisEngine:
    def __init__(self, config: SeedConfig, ids: IdFactory, clock: Clock) -> None:
        self._config = config
        self._ids = ids
        self._clock = clock

    def propose(self, ctx: TenantContext, incident: Incident) -> list[Hypothesis]:
        ctx.require_tenant(incident.tenant_id)
        return [
            Hypothesis.new(
                ctx, self._ids, self._clock, statement=seed.statement, confidence=seed.confidence
            )
            for seed in self._config.for_source(incident.source)
        ]


def load_seed_config(path: Path) -> SeedConfig:
    try:
        return SeedConfig.model_validate(yaml.safe_load(path.read_text(encoding="utf-8")))
    except (OSError, yaml.YAMLError, ValueError) as exc:
        raise ConfigurationError(f"invalid hypothesis seeds {path.name}: {exc}") from exc
