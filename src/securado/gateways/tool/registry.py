"""Tool registry: the approved tool manifests from configs/tools/*.yaml (ADR-0008).

A tool exists for the harness only if a reviewed manifest names it. Each
manifest fixes the tool's version, JSON Schemas for input and output, risk
class, required scopes, allowed roles, rate limit, timeout and output size
limit. Load-time checks reject anything loose: invalid schemas, inputs that
accept unknown fields, and write tools that are not idempotent.
"""

from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Self

import yaml
from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError
from pydantic import Field, JsonValue, model_validator

from securado.common.errors import ConfigurationError
from securado.contracts.base import Contract
from securado.contracts.task import Role
from securado.contracts.tool_call import TOOL_NAME_PATTERN, RiskClass
from securado.gateways.llm.client import ToolSpec
from securado.gateways.tool.interface import ToolDescriptor

MAX_ERRORS_REPORTED = 5


class ToolManifest(Contract):
    name: str = Field(pattern=TOOL_NAME_PATTERN, max_length=100)
    version: str = Field(pattern=r"^\d+\.\d+\.\d+$")
    description: str = Field(min_length=1, max_length=2000)
    risk_class: RiskClass
    input_schema: dict[str, JsonValue]
    output_schema: dict[str, JsonValue]
    required_scopes: frozenset[str] = frozenset()
    allowed_roles: frozenset[Role] = Field(min_length=1)
    rate_limit_per_minute: int = Field(default=60, ge=1, le=10_000)
    timeout_seconds: float = Field(default=10.0, gt=0, le=300)
    max_output_bytes: int = Field(default=65_536, ge=256, le=4_194_304)
    idempotent: bool = False

    @model_validator(mode="after")
    def _check(self) -> Self:
        for label, schema in (("input", self.input_schema), ("output", self.output_schema)):
            try:
                Draft202012Validator.check_schema(schema)
            except SchemaError as exc:
                raise ValueError(f"{self.name}: invalid {label}_schema: {exc.message}") from exc
        if self.input_schema.get("type") != "object":
            raise ValueError(f"{self.name}: input_schema must be an object")
        if self.input_schema.get("additionalProperties") is not False:
            raise ValueError(f"{self.name}: input_schema must set additionalProperties: false")
        if self.risk_class is not RiskClass.READ and not self.idempotent:
            raise ValueError(f"{self.name}: write tools must be idempotent")
        return self

    @property
    def is_write(self) -> bool:
        return self.risk_class is not RiskClass.READ

    def descriptor(self) -> ToolDescriptor:
        spec = ToolSpec(
            name=self.name, description=self.description, input_schema=self.input_schema
        )
        return ToolDescriptor(spec=spec, version=self.version, risk_class=self.risk_class)


def schema_errors(schema: Mapping[str, JsonValue], value: JsonValue) -> list[str]:
    """Readable validation errors (at most a few), or an empty list if valid."""
    validator = Draft202012Validator(dict(schema))
    errors = sorted(validator.iter_errors(value), key=lambda e: list(e.absolute_path))
    return [
        f"{'/'.join(str(p) for p in e.absolute_path) or '<root>'}: {e.message}"
        for e in errors[:MAX_ERRORS_REPORTED]
    ]


class ToolRegistry:
    """Read-only view over approved manifests. Unknown tools simply don't exist."""

    def __init__(self, manifests: Iterable[ToolManifest]) -> None:
        self._tools: dict[str, ToolManifest] = {}
        for manifest in manifests:
            if manifest.name in self._tools:
                raise ConfigurationError(f"duplicate tool manifest {manifest.name}")
            self._tools[manifest.name] = manifest

    def get(self, name: str) -> ToolManifest | None:
        return self._tools.get(name)

    def names(self) -> tuple[str, ...]:
        return tuple(sorted(self._tools))

    def for_role(self, role: Role) -> tuple[ToolManifest, ...]:
        return tuple(self._tools[n] for n in self.names() if role in self._tools[n].allowed_roles)


def load_registry(directory: Path) -> ToolRegistry:
    """Load every *.yaml in ``directory``; each file holds a ``tools:`` list."""
    manifests: list[ToolManifest] = []
    files = sorted(directory.glob("*.yaml"))
    if not files:
        raise ConfigurationError(f"no tool manifests in {directory}")
    for path in files:
        try:
            raw = yaml.safe_load(path.read_text(encoding="utf-8"))
            manifests.extend(ToolManifest.model_validate(item) for item in raw["tools"])
        except (OSError, yaml.YAMLError, ValueError, KeyError, TypeError) as exc:
            raise ConfigurationError(f"invalid tool manifest file {path.name}: {exc}") from exc
    return ToolRegistry(manifests)
