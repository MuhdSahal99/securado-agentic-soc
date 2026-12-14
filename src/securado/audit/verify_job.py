"""Periodic audit-chain verification and alerting (B-503, ADR-0029).

For every tenant with a chain, re-check what was appended since the last
accepted event (the anchor), and confirm the anchor itself is unchanged. A
full run re-checks every chain from genesis. A break raises an alert and
leaves the anchor where it was, so the alert repeats until someone acts.

    python -m securado.audit.verify_job [--full] [--interval SECONDS]

Exit code 2 when any chain is broken (one-shot mode), for cron alerting.
"""

import argparse
import sys
import threading
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Protocol

import structlog

from securado.audit.writer import AuditSink, ChainAnchor, verify_chain
from securado.common.clock import Clock, SystemClock
from securado.common.errors import ConfigurationError
from securado.common.tenancy import ActorKind, TenantContext

VERIFIER_ID = "audit-verifier"
BROKEN_EXIT = 2


class AnchorStore(Protocol):
    def get(self, tenant_id: str) -> ChainAnchor | None: ...

    def put(self, tenant_id: str, anchor: ChainAnchor, at: datetime) -> None: ...


class AlertSink(Protocol):
    def chain_broken(self, tenant_id: str, at_seq: int | None, reason: str) -> None: ...


class InMemoryAnchorStore:
    def __init__(self) -> None:
        self._anchors: dict[str, ChainAnchor] = {}
        self._lock = threading.Lock()

    def get(self, tenant_id: str) -> ChainAnchor | None:
        with self._lock:
            return self._anchors.get(tenant_id)

    def put(self, tenant_id: str, anchor: ChainAnchor, at: datetime) -> None:
        del at
        with self._lock:
            self._anchors[tenant_id] = anchor


class LogAlertSink:
    """Alert as a structured error log; paging and tickets hang off log routing (B-560)."""

    def __init__(self) -> None:
        self.raised: list[tuple[str, int | None, str]] = []

    def chain_broken(self, tenant_id: str, at_seq: int | None, reason: str) -> None:
        self.raised.append((tenant_id, at_seq, reason))
        structlog.get_logger().error(
            "alert.audit_chain_broken", tenant_id=tenant_id, seq=at_seq, reason=reason
        )


@dataclass(frozen=True)
class TenantResult:
    tenant_id: str
    ok: bool
    checked: int
    broken_at: int | None = None
    reason: str | None = None


@dataclass(frozen=True)
class VerifyDeps:
    audit: AuditSink
    anchors: AnchorStore
    alerts: AlertSink
    clock: Clock


class ChainVerifier:
    def __init__(self, deps: VerifyDeps) -> None:
        self._d = deps

    def run_once(self, *, full: bool = False) -> list[TenantResult]:
        results = [self.verify_tenant(t, full=full) for t in self._d.audit.tenants()]
        broken = [r for r in results if not r.ok]
        structlog.get_logger().info(
            "audit.verify_completed",
            tenants=len(results),
            broken=len(broken),
            checked=sum(r.checked for r in results),
            full=full,
        )
        return results

    def verify_tenant(self, tenant_id: str, *, full: bool = False) -> TenantResult:
        ctx = TenantContext(tenant_id=tenant_id, actor_id=VERIFIER_ID, actor_kind=ActorKind.SYSTEM)
        anchor = None if full else self._d.anchors.get(tenant_id)
        events = self._d.audit.read_from(ctx, anchor.seq if anchor else 0)
        result = verify_chain(events, anchor)
        if not result.ok:
            reason = result.reason or "broken"
            self._d.alerts.chain_broken(tenant_id, result.broken_at, reason)
            return TenantResult(tenant_id, False, result.checked, result.broken_at, reason)
        if events:
            last = events[-1]
            self._d.anchors.put(tenant_id, ChainAnchor(last.seq, last.hash), self._d.clock.now())
        return TenantResult(tenant_id, True, result.checked)


def any_broken(results: Sequence[TenantResult]) -> bool:
    return any(not r.ok for r in results)


def _postgres_verifier(dsn: str) -> ChainVerifier:
    from securado.audit.postgres import (  # noqa: PLC0415 - optional db extra
        PostgresAnchorStore,
        PostgresAuditSink,
        ensure_schema,
    )
    from securado.common.ids import UlidFactory  # noqa: PLC0415

    ensure_schema(dsn)
    clock = SystemClock()
    sink = PostgresAuditSink(dsn, UlidFactory(), clock)
    return ChainVerifier(VerifyDeps(sink, PostgresAnchorStore(dsn), LogAlertSink(), clock))


def main(argv: list[str] | None = None) -> int:
    from securado.common.logging import configure_logging  # noqa: PLC0415
    from securado.common.settings import load_settings  # noqa: PLC0415

    parser = argparse.ArgumentParser(prog="securado.audit.verify_job", description=__doc__)
    parser.add_argument("--full", action="store_true", help="re-check every chain from genesis")
    parser.add_argument("--interval", type=float, default=0.0, help="repeat every N seconds")
    args = parser.parse_args(argv)
    configure_logging()
    settings = load_settings()
    if settings.database_url is None:
        raise ConfigurationError("SECURADO_DATABASE_URL is required for the audit verify job")
    verifier = _postgres_verifier(settings.database_url.get_secret_value())
    stop = threading.Event()
    while True:
        results = verifier.run_once(full=args.full)
        if args.interval <= 0:
            return BROKEN_EXIT if any_broken(results) else 0
        stop.wait(args.interval)


if __name__ == "__main__":
    sys.exit(main())
