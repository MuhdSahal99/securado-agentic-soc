"""Per-tenant, per-tool token bucket driven by the injected Clock."""

from dataclasses import dataclass
from typing import Protocol

from securado.common.clock import Clock


class RateLimiter(Protocol):
    def allow(self, tenant_id: str, tool_name: str, per_minute: int) -> bool: ...


@dataclass
class _Bucket:
    tokens: float
    updated: float


class InMemoryRateLimiter:
    """Single-process limiter. A shared Redis limiter is backlog item B-205."""

    def __init__(self, clock: Clock) -> None:
        self._clock = clock
        self._buckets: dict[tuple[str, str], _Bucket] = {}

    def allow(self, tenant_id: str, tool_name: str, per_minute: int) -> bool:
        now = self._clock.monotonic()
        bucket = self._buckets.setdefault(
            (tenant_id, tool_name), _Bucket(tokens=float(per_minute), updated=now)
        )
        refill = (now - bucket.updated) * per_minute / 60.0
        bucket.tokens = min(float(per_minute), bucket.tokens + refill)
        bucket.updated = now
        if bucket.tokens < 1.0:
            return False
        bucket.tokens -= 1.0
        return True
