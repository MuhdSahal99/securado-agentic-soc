# ADR-0006: Tracing with OpenTelemetry, exported to self-hosted Langfuse

- Status: Accepted (owner agreed, 2026-12-12)
- Date: 2026-12-12

## Context
Spec section 11 requires a trace per run with spans for each model call, tool
call, policy decision and approval wait. Prompts can contain incident data, so
traces fall under Oman data residency. LangSmith is mainly a US or EU cloud
service and self-hosting it needs an enterprise licence. Langfuse can be
self-hosted and accepts OTLP/HTTP traces at `/api/public/otel`.

## Decision
1. Instrument with the OpenTelemetry SDK only (`harness/tracing.py`). No
   vendor SDK in harness code.
2. Export over OTLP/HTTP to a **self-hosted Langfuse** inside our environment.
   Langfuse authenticates with Basic auth built from its public and secret key.
3. Configure from env: `SECURADO_OTEL_EXPORTER` (`none` default, or `otlp`),
   `SECURADO_OTEL_ENDPOINT`, `SECURADO_LANGFUSE_PUBLIC_KEY`,
   `SECURADO_LANGFUSE_SECRET_KEY`, `SECURADO_OTEL_SERVICE_NAME`.
4. The tracer provider is built from settings and injected; nothing is
   registered globally. Tests use an in-memory exporter, so tracing is
   optional in tests and never needs a network.
5. Spans carry `securado.tenant_id` and `securado.run_id` (and
   `langfuse.session.id` = run id, so one run groups in Langfuse). Model spans
   use GenAI attributes (`gen_ai.usage.*`). Prompt and response text are never
   span attributes; string attributes are redacted before they are set.
6. Logs are structlog JSON with `tenant_id`, `run_id`, `trace_id`, `span_id`,
   redacted before rendering.

## Consequences
- Prompt-level data stays in our environment.
- Because export is plain OTLP, a collector can fan out to Grafana Tempo or
  Datadog later without code changes.
- We operate Langfuse (Postgres, ClickHouse, Redis, object storage). Its
  deployment is an ops task (backlog B-105).
