import pytest
from pydantic import ValidationError

from securado.common.errors import TenantIsolationError
from securado.common.tenancy import ActorKind, TenantContext


def ctx(tenant: str = "acme-oman") -> TenantContext:
    return TenantContext(tenant_id=tenant, actor_id="agent-triage", actor_kind=ActorKind.AGENT)


@pytest.mark.parametrize("bad", ["", "A", "Acme", "acme:evil", "-acme", "x" * 64])
def test_rejects_bad_tenant_ids(bad):
    with pytest.raises(ValidationError):
        ctx(bad)


def test_is_immutable():
    c = ctx()
    with pytest.raises(ValidationError):
        c.tenant_id = "other"  # type: ignore[misc]


def test_require_tenant_fails_closed():
    ctx().require_tenant("acme-oman")
    with pytest.raises(TenantIsolationError) as info:
        ctx().require_tenant("globex")
    assert info.value.details["resource_tenant"] == "globex"


def test_scoped_key_and_injection():
    assert ctx().scoped_key("runs", "run_1") == "t:acme-oman:runs:run_1"
    with pytest.raises(ValueError, match="invalid key part"):
        ctx().scoped_key("runs:t:globex")
    with pytest.raises(ValueError, match="at least one"):
        ctx().scoped_key()


def test_scopes():
    c = TenantContext(
        tenant_id="acme", actor_id="u1", actor_kind=ActorKind.HUMAN, scopes=frozenset({"case.read"})
    )
    assert c.has_scope("case.read")
    assert not c.has_scope("case.write")
