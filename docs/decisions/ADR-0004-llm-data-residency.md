# ADR-0004: LLM provider and data residency

- Status: Accepted (region pending compliance sign-off)
- Date: 2026-12-12

## Context
Securado operates under Oman data residency and compliance rules. The first
LLM provider is Claude Sonnet on AWS Bedrock. Bedrock has no region inside
Oman. Bedrock cross-region inference profiles (model ids prefixed `global.`,
`us.`, `eu.`, `apac.` ...) may route a request to a different region than the
one called.

## Decision
1. All model calls go through the LLM Gateway and the `LLMClient` interface.
   Bedrock is one adapter; on-prem or other providers can be added later
   without touching the harness.
2. The Bedrock region is pinned in settings: `SECURADO_BEDROCK_REGION=us-east-1`.
3. Cross-region inference profiles are rejected at startup unless
   `SECURADO_BEDROCK_ALLOW_CROSS_REGION=true` (default `false`), so requests
   stay in the pinned region.
4. Prompts and responses are logged as hashes by default; full capture needs
   `SECURADO_LLM_CAPTURE_FULL_PROMPTS=true`.
5. Secrets and PII are redacted before any prompt leaves the gateway
   (`securado.common.redaction`).

## Consequences
- `us-east-1` is **outside Oman**. Prompts, which can contain incident data,
  leave the country. **Compliance must sign off on this region before any
  real tenant data is sent.** Until then, use the fake LLM or synthetic data.
- If compliance rejects `us-east-1`, change the region setting or add an
  on-prem adapter; no harness code changes.
- Some newer models are offered on Bedrock only through cross-region
  profiles. Using one requires explicitly flipping the flag, which should
  itself need compliance approval.
