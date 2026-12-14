from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from securado.common.errors import ConfigurationError
from securado.contracts.task import Role
from securado.contracts.tool_call import RiskClass
from securado.gateways.tool.registry import (
    ToolManifest,
    ToolRegistry,
    load_registry,
    schema_errors,
)

CONFIG_DIR = Path(__file__).resolve().parents[2] / "configs" / "tools"


def manifest(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "name": "demo.read",
        "version": "1.0.0",
        "description": "Demo tool",
        "risk_class": "read",
        "input_schema": {
            "type": "object",
            "properties": {"q": {"type": "string"}},
            "required": ["q"],
            "additionalProperties": False,
        },
        "output_schema": {"type": "object"},
        "allowed_roles": ["investigation"],
    }
    base.update(overrides)
    return base


def test_real_configs_load() -> None:
    registry = load_registry(CONFIG_DIR)
    assert len(registry.names()) == 17 + 27  # 27 rp360.* tools (ADR-0032)
    assert registry.names() == tuple(sorted(registry.names()))
    isolate = registry.get("response.isolate_host")
    assert isolate is not None
    assert isolate.risk_class is RiskClass.DESTRUCTIVE
    assert isolate.is_write
    assert isolate.idempotent


def test_real_configs_writes_are_idempotent_and_response_is_investigation_only() -> None:
    registry = load_registry(CONFIG_DIR)
    for name in registry.names():
        m = registry.get(name)
        assert m is not None
        if m.is_write:
            assert m.idempotent, name
        if name.startswith("response.") and m.is_write:
            assert m.allowed_roles == frozenset({Role.INVESTIGATION}), name


def test_real_investigation_profile_tools_exist() -> None:
    registry = load_registry(CONFIG_DIR)
    for name in ("case.add_note", "case.propose_finding", "response.disable_account"):
        assert registry.get(name) is not None


def test_for_role_filters() -> None:
    registry = load_registry(CONFIG_DIR)
    comms = {m.name for m in registry.for_role(Role.COMMUNICATION)}
    assert "ticket.create" in comms
    assert not any(n.startswith("response.") for n in comms if n != "response.verify_outcome")


def test_descriptor_matches_manifest() -> None:
    m = ToolManifest.model_validate(manifest())
    d = m.descriptor()
    assert d.spec.name == "demo.read"
    assert d.version == "1.0.0"
    assert d.risk_class is RiskClass.READ
    assert d.spec.input_schema == m.input_schema
    assert not m.is_write


@pytest.mark.parametrize(
    ("overrides", "fragment"),
    [
        ({"input_schema": {"type": "nope", "additionalProperties": False}}, "invalid input_schema"),
        ({"output_schema": {"type": 5}}, "invalid output_schema"),
        ({"input_schema": {"type": "array"}}, "must be an object"),
        ({"input_schema": {"type": "object"}}, "additionalProperties"),
        ({"risk_class": "low_write"}, "must be idempotent"),
        ({"version": "v1"}, "version"),
        ({"allowed_roles": []}, "allowed_roles"),
        ({"timeout_seconds": 0}, "timeout_seconds"),
        ({"max_output_bytes": 10}, "max_output_bytes"),
        ({"surprise": True}, "surprise"),
    ],
)
def test_manifest_rejections(overrides: dict[str, Any], fragment: str) -> None:
    with pytest.raises(ValidationError, match=fragment):
        ToolManifest.model_validate(manifest(**overrides))


def test_idempotent_write_accepted() -> None:
    m = ToolManifest.model_validate(manifest(risk_class="high_write", idempotent=True))
    assert m.is_write


def test_duplicate_names_rejected() -> None:
    m = ToolManifest.model_validate(manifest())
    with pytest.raises(ConfigurationError, match="duplicate"):
        ToolRegistry([m, m])


def test_unknown_tool_is_none() -> None:
    assert ToolRegistry([]).get("shell.exec") is None


def test_empty_directory_rejected(tmp_path: Path) -> None:
    with pytest.raises(ConfigurationError, match="no tool manifests"):
        load_registry(tmp_path)


@pytest.mark.parametrize(
    "content",
    ["tools: [\n", "other: []\n", "tools:\n  - name: x\n", "- just a list\n"],
)
def test_bad_files_rejected(tmp_path: Path, content: str) -> None:
    (tmp_path / "bad.yaml").write_text(content, encoding="utf-8")
    with pytest.raises(ConfigurationError, match=r"bad\.yaml"):
        load_registry(tmp_path)


def test_schema_errors() -> None:
    schema = manifest()["input_schema"]
    assert schema_errors(schema, {"q": "x"}) == []
    errors = schema_errors(schema, {"q": 1, "extra": True})
    assert any(e.startswith("q:") for e in errors)
    assert any(e.startswith("<root>:") for e in errors)


def test_schema_errors_capped() -> None:
    schema = {"type": "array", "items": {"type": "integer"}}
    assert len(schema_errors(schema, ["a"] * 20)) == 5
