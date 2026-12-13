# ADR-0011: Agentic Gateway API for run lifecycle

- Status: Accepted
- Date: 2026-12-13

## Context
Spec section 12 asks for an Agentic Gateway that creates, cancels and
inspects runs with quotas, idempotent creation and status streaming. It is
the only entry point for starting agent work.

## Decision
1. FastAPI app with four routes: `POST /v1/runs`, `GET /v1/runs/{id}`,
   `POST /v1/runs/{id}/cancel`, `GET /v1/runs/{id}/events` (SSE).
2. The bearer token resolves to a full `TenantContext` (tenant, actor,
   scopes). The body cannot name a tenant (unknown fields are rejected).
   Static hashed tokens for now; OIDC is B-503.
3. Scopes: `runs:create`, `runs:read`, `runs:cancel`. Missing scope is 403.
   Another tenant's run is 404, never 403, so ids don't leak existence.
4. Creation needs an `Idempotency-Key` header and maps to the task's
   idempotency key, so the executor dedupes: first call 201, replays 200
   with the same run. Quotas: active (non-terminal) runs per tenant, and a
   budget ceiling per field; over quota is 429 with `Retry-After`.
5. Cancel is the human override: it moves the run to CANCELLED and bumps
   the fencing token, so the worker and the Tool Gateway refuse its writes.
6. The SSE stream sends the run view on each change and ends when the run
   is terminal or after `stream_max_seconds`. It polls the executor for now
   (B-209).
7. Error taxonomy maps to HTTP: 401, 403, 404, 409 (illegal transition),
   422 (validation), 429 (rate/quota), 503 (other retryable), 500.
   Bodies carry a stable `error` code.
8. Created and cancelled runs are written to the audit chain.

## Consequences
- The API stores only execution state; case truth stays in RiskPulse.
- A replay at quota currently gets 429 (B-208).
