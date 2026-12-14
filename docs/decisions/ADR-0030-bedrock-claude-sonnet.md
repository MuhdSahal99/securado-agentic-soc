# ADR-0030: Claude Sonnet 5.5 on Bedrock in us-east-1, through the Anthropic SDK

- Status: Accepted
- Date: 2026-12-14

## Context
Phase 7 connects the real model (B-202). The owner chose Amazon Bedrock in
`us-east-1` with Claude Sonnet as the agent model (closing B-001). AWS offers
Claude Sonnet 5.5 in `us-east-1` only through cross-region inference
profiles: the US geography profile (`us.anthropic.claude-sonnet-5-5`) or the
global one. ADR-0004 refused every cross-region profile.

## Decision
1. **Residency.** On 2026-12-14 the owner approved the US geography profile
   only. `SECURADO_BEDROCK_ALLOW_CROSS_REGION=true` now allows exactly the
   geography profile of the pinned region (`us.` for `us-*`); `global.` and
   other geographies are always refused. The check runs in `Settings`, in
   the LLM Gateway config loader and again in the adapter before each call.
2. **Client.** `BedrockLLMClient` uses the official Anthropic SDK's
   `AsyncAnthropicBedrock` (Messages API over `bedrock-runtime`), installed
   as the optional `bedrock` extra. AWS credentials come from the standard
   AWS chain (env vars, role or `SECURADO_AWS_PROFILE`), never from files in
   the repo.
3. **Request shape.** `thinking: between_tools` (no extended thinking; our
   message contract carries no thinking blocks, so none are replayed),
   `output_config.effort` from `SECURADO_BEDROCK_EFFORT` (low, medium or
   high; default medium for multistep tool use), no `temperature` (the model
   rejects non-default sampling values), `tool_choice` left as auto.
4. **Tool names.** Our names contain dots, which the API forbids; they are
   sent with `.` replaced by `__` and mapped back. A tool the request did not
   offer is passed on so policy denies it visibly; an unmappable name fails.
5. **One retry owner.** SDK retries are off (`max_retries=0`). The adapter
   sorts SDK errors: throttling to `RateLimitedError`, timeouts to
   `UpstreamTimeoutError`, connection and 5xx/overloaded to
   `UpstreamUnavailableError` (all retried by the gateway), 400/422 to
   `ValidationFailedError`, auth/permission/not-found to
   `ConfigurationError` (terminal: a person must act).
6. **Safety of output.** A tool use on a `max_tokens` or `refusal` turn is
   dropped, never acted on. Unknown stop reasons fail as retryable.
7. **Routing.** `configs/llm/models.bedrock.yaml` routes every tier to
   Sonnet 5.5 with no fallback model (Bedrock has no server-side fallback,
   and a second model would need its own residency review).
8. **Evals.** `make eval EVAL_MODEL=bedrock` runs the dataset on Bedrock
   with the `bedrock` thresholds profile.

## Consequences
- Data for model calls leaves Oman and may be processed in any US region.
- Prices in the routing file are Anthropic list prices; Bedrock bills
  separately, so cost budgets must be checked against the account (B-604).
- Nothing here has been run against a live Bedrock endpoint yet: the first
  run needs AWS credentials and model access in the account (B-603).
