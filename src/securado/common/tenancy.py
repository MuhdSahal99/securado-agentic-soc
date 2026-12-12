"""Explicit tenant context. Passed as a parameter; never stored globally."""

import re
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field

from securado.common.errors import TenantIsolationError

TENANT_ID_PATTERN = r"^[a-z0-9][a-z0-9-]{1,62}$"
_KEY_PART_RE = re.compile(r"^[A-Za-z0-9_.\-]+$")


class ActorKind(StrEnum):
    HUMAN = "human"
    AGENT = "agent"
    SYSTEM = "system"


class TenantContext(BaseModel):
    """Who is acting, for which tenant, with which scopes."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    tenant_id: str = Field(pattern=TENANT_ID_PATTERN)
    actor_id: str = Field(min_length=1, max_length=200)
    actor_kind: ActorKind
    scopes: frozenset[str] = frozenset()
    request_id: str | None = None

    def has_scope(self, scope: str) -> bool:
        return scope in self.scopes

    def require_tenant(self, tenant_id: str) -> None:
        """Fail closed when a resource belongs to another tenant."""
        if tenant_id != self.tenant_id:
            raise TenantIsolationError(
                "cross-tenant access denied",
                details={"context_tenant": self.tenant_id, "resource_tenant": tenant_id},
            )

    def scoped_key(self, *parts: str) -> str:
        """Build a tenant-prefixed key for caches, queues and locks."""
        if not parts:
            raise ValueError("scoped_key needs at least one part")
        for part in parts:
            if not _KEY_PART_RE.match(part):
                raise ValueError(f"invalid key part {part!r}")
        return ":".join(("t", self.tenant_id, *parts))
