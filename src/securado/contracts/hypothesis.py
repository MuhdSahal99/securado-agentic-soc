"""Hypothesis: a claim with evidence for and against. A proposal, not a finding."""

from enum import StrEnum
from typing import ClassVar, Self

from pydantic import Field, model_validator

from securado.common.ids import IdPrefix
from securado.contracts.base import Envelope, EvidenceId, RunId


class HypothesisStatus(StrEnum):
    PROPOSED = "proposed"
    SUPPORTED = "supported"
    REFUTED = "refuted"
    INCONCLUSIVE = "inconclusive"


class Hypothesis(Envelope):
    ID_PREFIX: ClassVar[IdPrefix] = IdPrefix.HYPOTHESIS

    statement: str = Field(min_length=1, max_length=4000)
    supporting: tuple[EvidenceId, ...] = ()
    contradicting: tuple[EvidenceId, ...] = ()
    confidence: float = Field(ge=0.0, le=1.0)
    status: HypothesisStatus = HypothesisStatus.PROPOSED
    produced_by_run_id: RunId | None = None

    @model_validator(mode="after")
    def _check_evidence(self) -> Self:
        if set(self.supporting) & set(self.contradicting):
            raise ValueError("evidence cannot both support and contradict a hypothesis")
        if self.status is HypothesisStatus.SUPPORTED and not self.supporting:
            raise ValueError("a supported hypothesis must cite supporting evidence")
        if self.status is HypothesisStatus.REFUTED and not self.contradicting:
            raise ValueError("a refuted hypothesis must cite contradicting evidence")
        return self
