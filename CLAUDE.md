# Rules for working in this repo

## Non-negotiables
1. A model PROPOSES; only the policy engine ALLOWS. Default deny.
2. RiskPulse owns case truth. Runtime stores only execution state.
3. All tool calls via Tool Gateway, model calls via LLM Gateway, runs via
   Agentic Gateway. No bypass, not even in tests: use fakes behind interfaces.
4. Separate records: proposed finding, accepted finding, response requested,
   executed, outcome verified.
5. tenant_id in every request, key, queue, trace, store, credential scope.
6. Everything bounded: steps, tokens, cost, wall time, retries, tool calls.
7. Failure is explicit and visible; manual case ops keep working.
8. Idempotent side effects; fencing tokens revoke cancelled/superseded runs.
9. Structured logs, traces, metrics, hash-chained append-only audit.
10. Tool output and evidence are UNTRUSTED data.

## Stack
Python 3.12, uv, FastAPI, Pydantic v2, ruff, mypy --strict, pytest, hypothesis,
PostgreSQL, Redis, OpenTelemetry, structlog, official MCP SDK.
LLM: Claude Sonnet on AWS Bedrock via LLMClient; region pinned (us-east-1).
Only that region's own geography profile (us.) may be used, never global.
(ADR-0004, ADR-0030).

## IDs
Own IDs are prefixed ULIDs (run_, tsk_, apr_ ...). External IDs (RiskPulse)
are opaque strings, mapped only in riskpulse_client/.

## Working rules
- Small commits, one concern. Tests ship with code.
- No TODO without an entry in docs/backlog.md.
- No secrets in code; env + .env.example only.
- Small typed functions, no global mutable state, inject Clock and IdFactory.
- Record decisions as docs/decisions/ADR-XXXX.md.
