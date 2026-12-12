"""Structured JSON logs via structlog, correlated with OpenTelemetry traces.

Each line carries tenant_id and run_id (bound per run), trace_id and span_id
(from the active span) and is redacted before rendering.
"""

import logging
from collections.abc import MutableMapping
from typing import Any, cast

import structlog
from opentelemetry import trace
from structlog.typing import FilteringBoundLogger

from securado.common.redaction import redact_value
from securado.common.tenancy import TenantContext

EventDict = MutableMapping[str, Any]


def add_trace_ids(_logger: object, _method: str, event: EventDict) -> EventDict:
    span_ctx = trace.get_current_span().get_span_context()
    if span_ctx.is_valid:
        event["trace_id"] = format(span_ctx.trace_id, "032x")
        event["span_id"] = format(span_ctx.span_id, "016x")
    return event


def redact_event(_logger: object, _method: str, event: EventDict) -> EventDict:
    return {key: redact_value(value) for key, value in event.items()}


def configure_logging(level: str = "INFO") -> None:
    """Call once at process start (API, worker, CLI)."""
    structlog.configure(
        processors=[
            structlog.contextvars.merge_contextvars,
            structlog.processors.add_log_level,
            structlog.processors.TimeStamper(fmt="iso", utc=True),
            add_trace_ids,
            redact_event,
            structlog.processors.JSONRenderer(sort_keys=True),
        ],
        wrapper_class=structlog.make_filtering_bound_logger(logging.getLevelName(level)),
        cache_logger_on_first_use=False,
    )


def run_logger(ctx: TenantContext, run_id: str | None = None) -> FilteringBoundLogger:
    """A logger bound to the tenant, actor and run."""
    logger = cast(FilteringBoundLogger, structlog.get_logger("securado"))
    return logger.bind(tenant_id=ctx.tenant_id, actor_id=ctx.actor_id, run_id=run_id)
