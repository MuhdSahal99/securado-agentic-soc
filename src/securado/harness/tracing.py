"""Run tracing on OpenTelemetry, exported over OTLP/HTTP to Langfuse (ADR-0006).

Every span carries tenant_id and run_id. String attributes are redacted before
they are set, and prompt or response text is never put on a span: only sizes,
hashes and usage numbers. The provider is built from Settings and passed in;
nothing is registered globally, so tests get an isolated in-memory exporter.
"""

import base64
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from decimal import Decimal
from enum import StrEnum

from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor, SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from opentelemetry.trace import Span, Tracer

from securado.common.errors import ConfigurationError
from securado.common.redaction import redact
from securado.common.settings import Settings, TraceExporter

AttrValue = str | int | float | bool
INSTRUMENTATION_NAME = "securado.harness"
_EXPORT_TIMEOUT_S = 10


class SpanName(StrEnum):
    RUN = "harness.run"
    STEP = "harness.step"
    LLM_CALL = "llm.call"
    TOOL_CALL = "tool.call"
    POLICY_DECISION = "policy.decision"
    APPROVAL_WAIT = "approval.wait"
    CHECKPOINT = "executor.checkpoint"
    ORCHESTRATOR_ROUND = "orchestrator.round"
    ORCHESTRATOR_NODE = "orchestrator.node"


def _clean(value: AttrValue) -> AttrValue:
    return redact(value).text if isinstance(value, str) else value


class RunTracer:
    """Opens tenant- and run-scoped spans. The only tracing entry point."""

    def __init__(self, tracer: Tracer) -> None:
        self._tracer = tracer

    @contextmanager
    def span(
        self,
        name: SpanName,
        *,
        tenant_id: str,
        run_id: str | None = None,
        attributes: Mapping[str, AttrValue] | None = None,
    ) -> Iterator[Span]:
        attrs: dict[str, AttrValue] = {"securado.tenant_id": tenant_id}
        if run_id is not None:
            attrs["securado.run_id"] = run_id
            attrs["langfuse.session.id"] = run_id
        for key, value in (attributes or {}).items():
            attrs[key] = _clean(value)
        with self._tracer.start_as_current_span(
            name.value, attributes=attrs, record_exception=True, set_status_on_exception=True
        ) as span:
            yield span


def set_attributes(span: Span, attributes: Mapping[str, AttrValue]) -> None:
    """Set more attributes after a span started, with the same redaction."""
    for key, value in attributes.items():
        span.set_attribute(key, _clean(value))


def set_llm_usage(
    span: Span, *, model: str, input_tokens: int, output_tokens: int, cost_usd: Decimal
) -> None:
    """GenAI semantic-convention attributes, which Langfuse maps to usage and cost."""
    span.set_attribute("gen_ai.request.model", model)
    span.set_attribute("gen_ai.usage.input_tokens", input_tokens)
    span.set_attribute("gen_ai.usage.output_tokens", output_tokens)
    span.set_attribute("securado.cost_usd", str(cost_usd))


def otlp_traces_endpoint(settings: Settings) -> str:
    if not settings.otel_endpoint:
        raise ConfigurationError("otel_exporter=otlp needs otel_endpoint")
    return settings.otel_endpoint.rstrip("/") + "/v1/traces"


def otlp_headers(settings: Settings) -> dict[str, str]:
    """Langfuse authenticates OTLP with Basic auth: public key and secret key."""
    if not (settings.langfuse_public_key and settings.langfuse_secret_key):
        return {}
    pair = f"{settings.langfuse_public_key}:{settings.langfuse_secret_key.get_secret_value()}"
    return {"Authorization": "Basic " + base64.b64encode(pair.encode()).decode()}


def otlp_exporter(settings: Settings) -> OTLPSpanExporter:
    return OTLPSpanExporter(
        endpoint=otlp_traces_endpoint(settings),
        headers=otlp_headers(settings),
        timeout=_EXPORT_TIMEOUT_S,
    )


def build_tracer_provider(settings: Settings) -> TracerProvider:
    """With otel_exporter=none, spans are created but go nowhere."""
    resource = Resource.create(
        {"service.name": settings.otel_service_name, "deployment.environment": settings.env.value}
    )
    provider = TracerProvider(resource=resource)
    if settings.otel_exporter is TraceExporter.OTLP:
        provider.add_span_processor(BatchSpanProcessor(otlp_exporter(settings)))
    return provider


def run_tracer(provider: TracerProvider) -> RunTracer:
    return RunTracer(provider.get_tracer(INSTRUMENTATION_NAME))


def in_memory_tracer() -> tuple[RunTracer, InMemorySpanExporter]:
    """Isolated tracer for tests: finished spans land in the returned exporter."""
    exporter = InMemorySpanExporter()
    provider = TracerProvider()
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    return run_tracer(provider), exporter
