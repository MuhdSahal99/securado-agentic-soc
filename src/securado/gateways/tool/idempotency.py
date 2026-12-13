"""Idempotency store for write tools: one execution per key, replay after.

``begin`` reserves every key of a call. A completed key with the same args
hash returns the stored invocation (replay); a different hash is a conflict;
a key still in flight is a retryable error, so a duplicate never runs twice
in parallel. Keys are always tenant-scoped.
"""

from collections.abc import Sequence
from typing import Protocol

from securado.common.errors import UpstreamUnavailableError, ValidationFailedError
from securado.gateways.tool.interface import ToolInvocation


class IdempotencyStore(Protocol):
    def begin(self, tenant_id: str, keys: Sequence[str], args_hash: str) -> ToolInvocation | None:
        """Return a stored invocation to replay, or reserve ``keys`` and return None."""
        ...

    def complete(self, tenant_id: str, keys: Sequence[str], invocation: ToolInvocation) -> None: ...

    def abandon(self, tenant_id: str, keys: Sequence[str]) -> None:
        """Release a reservation so a later retry can run (retryable failures)."""
        ...


class InMemoryIdempotencyStore:
    """Single-process store for tests and local runs. Postgres store: B-204."""

    def __init__(self) -> None:
        self._done: dict[tuple[str, str], tuple[str, ToolInvocation]] = {}
        self._pending: dict[tuple[str, str], str] = {}

    def begin(self, tenant_id: str, keys: Sequence[str], args_hash: str) -> ToolInvocation | None:
        for key in keys:
            done = self._done.get((tenant_id, key))
            if done is None:
                continue
            stored_hash, invocation = done
            if stored_hash != args_hash:
                raise ValidationFailedError(
                    "idempotency key reused with different arguments", details={"key": key}
                )
            return invocation
        if any((tenant_id, key) in self._pending for key in keys):
            raise UpstreamUnavailableError("duplicate call still in flight")
        for key in keys:
            self._pending[(tenant_id, key)] = args_hash
        return None

    def complete(self, tenant_id: str, keys: Sequence[str], invocation: ToolInvocation) -> None:
        for key in keys:
            args_hash = self._pending.pop((tenant_id, key), "")
            self._done[(tenant_id, key)] = (args_hash, invocation)

    def abandon(self, tenant_id: str, keys: Sequence[str]) -> None:
        for key in keys:
            self._pending.pop((tenant_id, key), None)
