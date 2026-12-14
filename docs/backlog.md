# Backlog

Every TODO in code must have an entry here. Grouped by the phase that owns it.

## Needs an owner decision
- **B-001** Compliance sign-off for Bedrock in `us-east-1` (outside Oman). Done 2026-12-14: owner approved `us-east-1` with the US geography profile only (ADR-0030).
- **B-002** RiskPulse API: OpenAPI spec and sandbox access for the real adapter. Done 2026-12-14 for the RP360 standalone bundle (ADR-0031).
- **B-003** Hypothesis Engine contract: final schema. Phase 5 ships `StubHypothesisEngine` with reviewed seeds per alert family (ADR-0023).
- **B-004** Approver identities (SSO / IdP) and approval notification channel (Slack, Teams, email).
- **B-005** First real SIEM, EDR and CTI sources.
- **B-006** Deployment model: single-tenant dedicated vs shared control plane.
- **B-007** Audit retention and export format (SIEM export, WORM storage).

## Phase 2: harness core
- **B-101** `DurableExecutor` interface and Postgres implementation (checkpoints, leases); persists `Run` and its fencing token. (ADR-0001) Done in Phase 2 Batches 5 and 6.
- **B-113** Tenant fairness in `acquire` (today oldest-first across all tenants) and per-tenant concurrency caps (Phase 3, Agentic Gateway quotas).
- **B-114** Checkpoint retention: prune old checkpoints per run, keep the latest and any referenced by audit.
- **B-102** Policy engine (default deny, YAML rules, matched-rule logging, property tests). Done in Phase 2 Batch 2 (ADR-0007).
- **B-107** Asset criticality source: today the caller passes it and unknown counts as critical. Wire it to RiskPulse asset context in Phase 3.
- **B-103** Budgets: per-run and per-tenant enforcement using `Budget`; Decimal cost accounting. Done in Phase 2 Batch 3.
- **B-108** Shared per-tenant ledger (Postgres or Redis) for daily token and cost limits across workers; today `InMemoryTenantLedger`.
- **B-109** Oscillating-hypothesis detection in termination, once hypotheses flow through the loop (Phase 5).
- **B-111** Guardrails (`harness/guardrails.py`): flag instruction-like content inside untrusted data and output validators, plus the malicious log and ticket test corpus (Phase 6). Phase 2 only delimits and escapes untrusted text. Detection, sanitizing, secret-arg blocking and output checks done in Phase 6 Batch 1 (ADR-0024); corpus and suite done in Phase 6 Batch 2 (`fixtures/injection/corpus.yaml`, `tests/injection/`).
- **B-112** Role profiles for triage, verdict validation and communication, and a loader for all of `configs/agents/` (Phase 5). Done in Phase 5 Batch 1 (ADR-0018).
- **B-115** Done in Phase 4 Batches 1 to 3 (ADR-0012 to ADR-0014). Persist an `ApprovalRequest` when policy says REQUIRE_APPROVAL, and inject the decision into context on resume (Phase 4). Phase 2 parks the run in WAITING_APPROVAL and audits `approval.required`.
- **B-116** Asset criticality and model confidence in `PolicyInput` from the loop (today: unknown and none, which is the strictest case).
- **B-117** Tool-call idempotency across a crash between invoke and checkpoint: the Phase 3 Tool Gateway must dedupe by tool name plus args hash per run, since a resumed model can issue a new tool_use id. Done in Phase 3 Batch 2 for writes (ADR-0009).
- **B-110** Model price table from config per tenant and model tier (Phase 3 LLM Gateway). Global table in `configs/llm/models.yaml` done in Batch 4; per-tenant prices still open; harness takes it from the LLM config since Batch 6.
- **B-104** Tracing and structured logging (OpenTelemetry, structlog) wired with tenant and run ids. Done in Phase 2 Batch 1 (ADR-0006); metrics follow in Phase 3.
- **B-105** Deploy self-hosted Langfuse (v3) in the Oman environment and set `SECURADO_OTEL_*` and `SECURADO_LANGFUSE_*` for each service. (ADR-0006)
- **B-106** OpenTelemetry metrics (run latency, steps, cost, tool error rate, approval wait, queue age, stalled tasks).

## Phase 3: gateways
- **B-201** LLM Gateway around `LLMClient`: redaction, retries with backoff, fallback, hash-only logging. Done in Phase 3 Batch 4 (ADR-0010); jitter on backoff still open.
- **B-202** Bedrock adapter, using the region pin and cross-region guard in `Settings`. Done in Phase 7 Batch 1 (ADR-0030).
- **B-203** Tool Gateway and registry from `configs/tools/*.yaml`. Registry and manifests done in Phase 3 Batch 1 (ADR-0008); `RegistryToolGateway` in Batch 2 (ADR-0009).
- **B-204** Postgres idempotency store for tool writes (today: in-memory, single process). Must reserve keys atomically across workers.
- **B-205** Shared per-tenant rate limiter (Redis) for tool and LLM calls, replacing the in-process token bucket.
- **B-206** Agent scopes: the harness builds the agent `TenantContext` with no scopes, so the gateway would deny every tool. Derive scopes from the role profile intersected with tenant grants. Profile scopes done in Phase 3 Batch 6; per-tenant grants still open.
- **B-207** Downstream fencing: write adapters must send `fencing_token` and `idempotency_key` to RiskPulse and other targets so a run cancelled after the gateway check is still refused there. The mock action backend enforces this (Batch 3); `RiskPulseClient.add_note` has no fencing parameter yet.

- **B-208** Agentic Gateway: a create replay at the active-run quota gets 429 instead of the existing run, because the executor has no lookup by idempotency key yet.
- **B-209** Run event stream polls the executor; switch to Postgres LISTEN/NOTIFY or Redis pub/sub so many watchers don't poll.

## Phase 4: approvals and MCP
- **B-401** Retention and archival for resolved approvals and action records.
- **B-403** Notify the approver group (chat or email) when a request opens and before it expires.
- **B-402** Run `ApprovalService.sweep` on a schedule (worker loop or cron) in deployed environments.
- **B-404** Mount the MCP server on streamable HTTP with bearer auth in the deployed app (today: sessions are built in-process and tested over the SDK's memory transport).
- **B-406** Harness: check the tool's input schema before opening an approval, so humans are never asked to approve a call the gateway would refuse anyway.
- **B-407** Real MCP connectors (stdio and streamable HTTP) with per-server credentials from the secret store, and `verify_allow_list` wired into startup.
- **B-405** Share the governed tool-call path between the harness and the MCP dispatcher (policy, approval, invoke are duplicated in two small places today).

## Phase 5: orchestrator and roles
- **B-551** AI-assisted and adaptive workflow selection (spec section 7); the MVP selects by incident source.
- **B-552** Cancelling an orchestrator run should cancel its running children at once (today: only if the cancel lands while a worker drives the orchestrator round; otherwise the children finish on their own budgets). (ADR-0022)
- **B-554** Intake: a replayed alert at the active-run quota gets 429 instead of its existing run (same as B-208).
- **B-553** An approval decided while its orchestrator run waits on children is picked up by the sweeper, not at once (`ApprovalService._resolve` only resumes WAITING_APPROVAL runs).

## Phase 6: hardening
- **B-503** Agentic Gateway authentication via OIDC/JWT with tenant and scope claims, replacing static service tokens.
- **B-501** Real migration tool for Postgres schemas (today: idempotent `ensure_schema`).
- **B-502** Connection pooling for Postgres sinks (today: one connection per call).
- **B-503** Periodic `verify_chain` job and alerting on a broken audit chain. Done in Phase 6 Batch 7 (ADR-0029).
- **B-555** Model-based injection classifier behind the LLM Gateway, scored against the Batch 2 corpus, to complement the regex guardrails (ADR-0024).
- **B-556** Postgres row-level security keyed on a per-connection tenant setting, so a query that forgets `tenant_id` returns nothing (ADR-0025).
- **B-557** Deterministic escalation note to RiskPulse (no model) when an orchestration escalates for a failed child, retried until RiskPulse accepts it (ADR-0026).
- **B-558** Profile the Postgres path under load (0.65 incidents/s vs 4.7 in memory, ADR-0027) with connection pooling (B-502), and add a load floor to CI once stable.
- **B-559** First eval baseline on Bedrock (after B-202): tune the `bedrock` thresholds, grow the dataset (phishing, DLP, disputed verdicts that need review), and run it nightly.
- **B-560** Route `alert.*` logs (audit chain broken, and later others) to the on-call channel, and schedule `make audit-verify` (incremental hourly, full daily) in deployed environments.

## Phase 7: real integrations
- **B-601** Real RiskPulse adapter, mapping RiskPulse fields and statuses only inside `riskpulse_client/`. RP360 client and RiskPulseClient done in Phase 7 Batch 2 (ADR-0031).
- **B-603** First live Bedrock call: AWS credentials and Claude Sonnet 5.5 model access in the account, then `make eval EVAL_MODEL=bedrock` (feeds B-559).
- **B-606** RP360 tools for investigation marks and link decisions (`/v3/investigate/{id}/marks`, `/links`), and verdict corrections, once the base flow runs live.
- **B-607** Durable RP360 runs: Postgres stores and the approvals API instead of the in-memory CLI stack, so a run parked on an approval survives a restart; a scheduled poller.
- **B-605** First run against the real RP360 bundle: check the fake's assumptions (note events carry `payload.text`, escalation and response-action routes take no `expected_version`, report step bodies) and fix the fake and client where they differ.
- **B-604** Confirm Bedrock prices for Claude Sonnet 5.5 in the account and update `configs/llm/models.bedrock.yaml` (cost budgets use them).

## Developer experience
- **B-901** Optional `.env` loading for local runs (settings read the process environment only today).
- **B-902** `make eval` target (Phase 6 evals). Done in Phase 6 Batch 6 (ADR-0028).
