"""Fixture data for mock read tools, per tenant (configs/mock/fixtures.yaml).

Lookups are by tenant first, so one tenant's fixture is invisible to
another. A missing entry is NotFound, exactly like a real backend.
"""

from pathlib import Path

import yaml
from pydantic import JsonValue

from securado.common.errors import ConfigurationError, NotFoundError
from securado.common.tenancy import TenantContext
from securado.contracts.base import Contract

DEFAULT_KEY = "default"

# Which arguments form the lookup key for each fixture-backed read tool.
KEY_FIELDS: dict[str, tuple[str, ...]] = {
    "evidence.query": (),
    "entity.lookup": ("kind", "value"),
    "cti.enrich": ("kind", "value"),
    "graph.neighbors": ("kind", "value"),
    "ml.score": ("kind", "value"),
    "asset.context": ("host",),
    "user.context": ("user",),
}


class MockFixtures(Contract):
    """tenant -> tool -> lookup key -> output."""

    tenants: dict[str, dict[str, dict[str, JsonValue]]]

    def lookup(self, ctx: TenantContext, tool: str, args: dict[str, JsonValue]) -> JsonValue:
        fields = KEY_FIELDS.get(tool)
        if fields is None:
            raise NotFoundError(f"no fixtures for {tool}")
        key = ":".join(str(args[f]) for f in fields) if fields else DEFAULT_KEY
        entries = self.tenants.get(ctx.tenant_id, {}).get(tool, {})
        if key in entries:
            return entries[key]
        if DEFAULT_KEY in entries:
            return entries[DEFAULT_KEY]
        raise NotFoundError(f"{tool}: nothing known about {key}", details={"key": key})


def load_fixtures(path: Path) -> MockFixtures:
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
        return MockFixtures.model_validate(raw)
    except (OSError, yaml.YAMLError, ValueError) as exc:
        raise ConfigurationError(f"invalid mock fixtures {path.name}: {exc}") from exc
