"""Caller authentication for the Agentic Gateway.

The token maps to a full TenantContext (tenant, actor, scopes); the request
body never chooses the tenant. Only SHA-256 digests of tokens are held.
"""

import hashlib
import hmac
from collections.abc import Mapping
from typing import Protocol

from securado.common.errors import UnauthenticatedError
from securado.common.tenancy import TenantContext

BEARER = "bearer "


class Authenticator(Protocol):
    def authenticate(self, authorization: str | None) -> TenantContext: ...


def token_digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


class StaticTokenAuthenticator:
    """Fixed token table (dev, tests, service accounts). OIDC later: B-503."""

    def __init__(self, contexts_by_digest: Mapping[str, TenantContext]) -> None:
        self._contexts = dict(contexts_by_digest)

    def authenticate(self, authorization: str | None) -> TenantContext:
        if not authorization or not authorization.lower().startswith(BEARER):
            raise UnauthenticatedError("missing bearer token")
        digest = token_digest(authorization[len(BEARER) :].strip())
        for known, ctx in self._contexts.items():
            if hmac.compare_digest(known, digest):
                return ctx
        raise UnauthenticatedError("unknown token")
