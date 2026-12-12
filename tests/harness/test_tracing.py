import base64
from decimal import Decimal

import pytest
from opentelemetry.trace import StatusCode

from securado.common.settings import Settings
from securado.harness.tracing import (
    SpanName,
    build_tracer_provider,
    in_memory_tracer,
    otlp_exporter,
    otlp_headers,
    otlp_traces_endpoint,
    set_attributes,
    set_llm_usage,
)

RUN = "run_01ARZ3NDEKTSV4RRFFQ69G5FAV"


def test_span_carries_tenant_and_run():
    tracer, exporter = in_memory_tracer()
    with tracer.span(SpanName.TOOL_CALL, tenant_id="acme", run_id=RUN, attributes={"tool": "x"}):
        pass
    (span,) = exporter.get_finished_spans()
    assert span.name == "tool.call"
    assert span.attributes["securado.tenant_id"] == "acme"
    assert span.attributes["securado.run_id"] == RUN
    assert span.attributes["langfuse.session.id"] == RUN
    assert span.attributes["tool"] == "x"


def test_nested_spans_share_trace():
    tracer, exporter = in_memory_tracer()
    with (
        tracer.span(SpanName.RUN, tenant_id="acme", run_id=RUN),
        tracer.span(SpanName.LLM_CALL, tenant_id="acme", run_id=RUN),
    ):
        pass
    child, parent = exporter.get_finished_spans()
    assert child.parent is not None
    assert child.parent.span_id == parent.context.span_id
    assert child.context.trace_id == parent.context.trace_id


def test_string_attributes_are_redacted():
    tracer, exporter = in_memory_tracer()
    with tracer.span(
        SpanName.STEP, tenant_id="acme", attributes={"note": "api_key=abc123 for bob@x.com"}
    ) as span:
        set_attributes(span, {"later": "Bearer abc.def"})
    (finished,) = exporter.get_finished_spans()
    assert "abc123" not in finished.attributes["note"]
    assert "bob@x.com" not in finished.attributes["note"]
    assert "abc.def" not in finished.attributes["later"]


def test_exception_marks_span_error():
    tracer, exporter = in_memory_tracer()
    with pytest.raises(RuntimeError), tracer.span(SpanName.STEP, tenant_id="acme"):
        raise RuntimeError("boom")
    (span,) = exporter.get_finished_spans()
    assert span.status.status_code is StatusCode.ERROR
    assert span.events[0].name == "exception"


def test_llm_usage_attributes():
    tracer, exporter = in_memory_tracer()
    with tracer.span(SpanName.LLM_CALL, tenant_id="acme") as span:
        set_llm_usage(span, model="m", input_tokens=10, output_tokens=5, cost_usd=Decimal("0.01"))
    attrs = exporter.get_finished_spans()[0].attributes
    assert attrs["gen_ai.usage.input_tokens"] == 10
    assert attrs["gen_ai.usage.output_tokens"] == 5
    assert attrs["securado.cost_usd"] == "0.01"


def test_provider_without_exporter_is_inert():
    provider = build_tracer_provider(Settings(otel_exporter="none"))
    assert provider.resource.attributes["service.name"] == "securado-agentic"


def test_otlp_exporter_uses_langfuse_basic_auth():
    settings = Settings(
        otel_exporter="otlp",
        otel_endpoint="http://langfuse:3000/api/public/otel/",
        langfuse_public_key="pk-lf-1",
        langfuse_secret_key="sk-lf-2",  # noqa: S106
    )
    assert otlp_traces_endpoint(settings) == "http://langfuse:3000/api/public/otel/v1/traces"
    expected = base64.b64encode(b"pk-lf-1:sk-lf-2").decode()
    assert otlp_headers(settings) == {"Authorization": f"Basic {expected}"}
    otlp_exporter(settings).shutdown()


def test_otlp_without_keys_sends_no_auth_header():
    settings = Settings(otel_exporter="otlp", otel_endpoint="http://collector:4318")
    assert otlp_headers(settings) == {}
    assert build_tracer_provider(settings).resource is not None


@pytest.mark.parametrize(
    "fields",
    [
        {"otel_exporter": "otlp"},
        {"otel_exporter": "otlp", "otel_endpoint": "langfuse:3000"},
        {
            "otel_exporter": "otlp",
            "otel_endpoint": "http://langfuse:3000/api/public/otel",
            "langfuse_public_key": "pk-lf-1",
        },
    ],
)
def test_otlp_settings_validated(fields):
    with pytest.raises(ValueError):
        Settings(**fields)
