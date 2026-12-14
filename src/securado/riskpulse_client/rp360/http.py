"""HTTP transport to the RP360 API (ADR-0031).

Only this package speaks RP360's wire format. Every response body is
untrusted data. Errors come back as ``{"detail": {"code": ..., "message":
...}}``; we branch on ``code`` (never on the message) and turn each into one
of our error types, so the Tool Gateway and harness treat RP360 failures the
same way as any other backend's.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

import httpx2
from pydantic import JsonValue

from securado.common.errors import (
    ConfigurationError,
    NotFoundError,
    PolicyDeniedError,
    RateLimitedError,
    SecuradoError,
    UpstreamTimeoutError,
    UpstreamUnavailableError,
    ValidationFailedError,
)

MAX_RESPONSE_BYTES = 2_000_000
_SERVER_ERROR = 500
_NOT_FOUND = 404
_TOO_MANY = 429

# RP360 error codes -> our error type. Unknown codes fall back on the status.
_POLICY_CODES = frozenset(
    {"not_assignee", "not_signer", "senior_required", "assign_others_disabled", "forbidden"}
)
_CONFIG_CODES = frozenset({"commands_disabled", "flag_disabled", "external_writes_disabled"})


class Rp360VersionConflictError(ValidationFailedError):
    """``409 version_conflict``: the incident changed; read it again and retry."""

    code = "rp360_version_conflict"


class Rp360IllegalTransitionError(ValidationFailedError):
    """``409 illegal_transition``: the incident is not in a state that allows this."""

    code = "rp360_illegal_transition"


class Rp360IdempotencyConflictError(ValidationFailedError):
    """``409 idempotency_conflict``: the key was used before with another body."""

    code = "rp360_idempotency_conflict"


def _detail(response: httpx2.Response) -> tuple[str, str, Mapping[str, Any]]:
    try:
        body = response.json()
    except ValueError:
        return "", response.text[:300], {}
    detail = body.get("detail") if isinstance(body, dict) else None
    if isinstance(detail, dict):
        return str(detail.get("code", "")), str(detail.get("message", ""))[:300], detail
    return "", str(detail or "")[:300], {}


def error_for(response: httpx2.Response, path: str) -> SecuradoError:  # noqa: PLR0911
    """Turn a non-2xx RP360 response into our error type."""
    code, message, detail = _detail(response)
    details = {"path": path[:200], "status": str(response.status_code), "rp360_code": code[:100]}
    allowed = detail.get("allowed")
    if isinstance(allowed, list):
        details["allowed"] = ",".join(str(a) for a in allowed)[:500]
    text = f"RP360 {response.status_code} {code or 'error'}: {message}"
    match code:
        case "version_conflict":
            return Rp360VersionConflictError(text, details=details)
        case "illegal_transition":
            return Rp360IllegalTransitionError(text, details=details)
        case "idempotency_conflict":
            return Rp360IdempotencyConflictError(text, details=details)
        case c if c in _POLICY_CODES:
            return PolicyDeniedError(text, details=details)
        case c if c in _CONFIG_CODES:
            return ConfigurationError(text, details=details)
    if response.status_code == _NOT_FOUND:
        return NotFoundError(text, details=details)
    if response.status_code == _TOO_MANY:
        return RateLimitedError(text, details=details)
    if response.status_code >= _SERVER_ERROR:
        # 501/503 "not available in the standalone bundle" never heals on retry.
        if code == "source_unavailable" or response.status_code == 501:  # noqa: PLR2004
            return ConfigurationError(text, details=details)
        return UpstreamUnavailableError(text, details=details)
    return ValidationFailedError(text, details=details)


@dataclass(frozen=True)
class Rp360Http:
    """Thin async HTTP wrapper. Inject ``client`` (an httpx2.AsyncClient)."""

    client: httpx2.AsyncClient
    max_response_bytes: int = MAX_RESPONSE_BYTES

    async def get(self, path: str, params: Mapping[str, str | int | bool] | None = None) -> Any:  # noqa: ANN401
        return await self._send("GET", path, params=params)

    async def write(
        self,
        method: str,
        path: str,
        body: Mapping[str, JsonValue] | None,
        *,
        idempotency_key: str | None,
        params: Mapping[str, str | int | bool] | None = None,
    ) -> Any:  # noqa: ANN401
        headers = {"Idempotency-Key": idempotency_key} if idempotency_key else {}
        return await self._send(method, path, params=params, body=body, headers=headers)

    async def _send(
        self,
        method: str,
        path: str,
        *,
        params: Mapping[str, str | int | bool] | None = None,
        body: Mapping[str, JsonValue] | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> Any:  # noqa: ANN401
        query = {
            k: str(v).lower() if isinstance(v, bool) else str(v) for k, v in (params or {}).items()
        }
        try:
            response = await self.client.request(
                method,
                path,
                params=query,
                json=dict(body) if body is not None else None,
                headers=dict(headers or {}),
            )
        except httpx2.TimeoutException as exc:
            raise UpstreamTimeoutError("RP360 timed out", details={"path": path[:200]}) from exc
        except httpx2.TransportError as exc:
            raise UpstreamUnavailableError(
                "RP360 is unreachable", details={"path": path[:200]}
            ) from exc
        if len(response.content) > self.max_response_bytes:
            raise UpstreamUnavailableError("RP360 response too large", details={"path": path[:200]})
        if response.status_code >= 400:  # noqa: PLR2004
            raise error_for(response, path)
        if not response.content:
            return None
        try:
            return response.json()
        except ValueError as exc:
            raise UpstreamUnavailableError(
                "RP360 sent a body that is not JSON", details={"path": path[:200]}
            ) from exc


def make_http(base_url: str, *, timeout_seconds: float, token: str | None = None) -> Rp360Http:
    headers = {"Accept": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    client = httpx2.AsyncClient(
        base_url=base_url.rstrip("/"), timeout=timeout_seconds, headers=headers
    )
    return Rp360Http(client)
