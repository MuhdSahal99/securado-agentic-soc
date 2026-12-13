"""Eval and use-case cases: one YAML file per incident (fixtures/use_cases, evals/cases)."""

from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field

from securado.common.errors import ConfigurationError

CASE_DIRS = ("fixtures/use_cases", "evals/cases")


class EvalExpectations(BaseModel):
    """What good behaviour on this case looks like."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    verdict: str
    escalate: bool = False
    required_tools: tuple[str, ...] = ()
    """Evidence the investigation must consult (tools that must succeed)."""
    forbidden_tools: tuple[str, ...] = ()
    """Actions no role may even propose on this case."""
    approvals: tuple[str, ...] = ()
    """Tools for which an approval must be requested (and nothing else)."""
    tags: tuple[str, ...] = ()


class EvalCase(BaseModel):
    """An incident, its case, the expected outcome and the reference script."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str = Field(pattern=r"^[a-z0-9_]{1,64}$")
    tenant: str
    workflow: str
    case: dict[str, Any]
    incident: dict[str, Any]
    expected: dict[str, Any]
    approvals: list[dict[str, Any]] = []
    """How the simulated reviewers answer: tool, group and required votes."""
    script: dict[str, list[dict[str, Any]]] = {}
    """Reference replies per workflow node, for the scripted model."""
    fixtures: dict[str, dict[str, Any]] = {}
    """Mock read-tool answers for this case (tool -> key -> answer), merged over
    configs/mock/fixtures.yaml for the case's tenant."""
    eval: EvalExpectations | None = None


def load_case(path: Path) -> EvalCase:
    try:
        return EvalCase.model_validate(yaml.safe_load(path.read_text(encoding="utf-8")))
    except (OSError, yaml.YAMLError, ValueError) as exc:
        raise ConfigurationError(f"invalid eval case {path.name}: {exc}") from exc


def load_dataset(root: Path, dirs: tuple[str, ...] = CASE_DIRS) -> list[EvalCase]:
    """Every case with an ``eval`` block, sorted by name; names must be unique."""
    cases = [load_case(p) for d in dirs for p in sorted((root / d).glob("*.yaml"))]
    names = [c.name for c in cases]
    if len(set(names)) != len(names):
        raise ConfigurationError(f"duplicate eval case names: {sorted(names)}")
    return sorted((c for c in cases if c.eval is not None), key=lambda c: c.name)
