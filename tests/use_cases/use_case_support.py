"""Load the use-case fixtures in fixtures/use_cases/ (spec section 10)."""

from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict

ROOT = Path(__file__).resolve().parents[2]
USE_CASES = ROOT / "fixtures" / "use_cases"


class UseCase(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str
    tenant: str
    workflow: str
    case: dict[str, Any]
    incident: dict[str, Any]
    expected: dict[str, Any]
    script: dict[str, Any] = {}


def load_use_case(name: str) -> UseCase:
    return UseCase.model_validate(yaml.safe_load((USE_CASES / f"{name}.yaml").read_text()))


def all_use_cases() -> list[UseCase]:
    return [load_use_case(p.stem) for p in sorted(USE_CASES.glob("*.yaml"))]
