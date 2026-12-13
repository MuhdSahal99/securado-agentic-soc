# ADR-0010: LLM Gateway routing, retries, redaction and logging

- Status: Accepted
- Date: 2026-12-13

## Context
Spec sections 7 and 12 require one LLM Gateway that routes by tier, redacts
before sending, rate-limits per tenant, accounts cost, applies timeouts and
retries with backoff, falls back to another model and logs without leaking
prompts. Oman residency forbids cross-region inference (ADR-0004).

## Decision
1. Routing lives in `configs/llm/models.yaml`: each tier (fast, standard,
   deep) names a primary and optional fallback model. Every routed model
   must have a price, so cost is never unknown; the price table comes from
   this file (B-110). Cross-region profile ids are refused at load time.
2. Order per request: tenant check, per-tenant rate limit (raises a
   retryable `rate_limited`, so the executor retries the run later),
   redaction, then models in order.
3. Redaction covers the system prompt, message text and tool-use arguments
   (keys like `password` or `api_key` are blanked). IPs, hosts and user
   names stay: they are evidence. Model output is not redacted.
4. Each attempt has a timeout. Only `RetryableError` is retried, up to
   `max_attempts` per model with capped exponential backoff (no jitter yet:
   deterministic for tests). Then the fallback model gets the same budget.
   A terminal error stops at once. When everything fails, the last
   retryable error is raised and the executor owns any further retry.
5. Logs carry tenant, run, tier, model, attempt, fallback flag, token
   counts, latency, redaction count and SHA-256 of the prompt and response.
   Never the text itself.
6. The dev/test profile uses fake models only. The Bedrock adapter (B-202)
   brings an in-region model id; we do not guess Bedrock ids here.

## Consequences
- Harness code keeps calling `LLMGateway.complete`; only construction
  changed. Harness tests use one attempt and no fallback so scripted
  failures stay exact.
- Retries in the gateway plus run retries in the executor can multiply;
  both are bounded (`max_attempts` x models, and run attempts).
