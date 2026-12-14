# Architecture

Securado's agentic layer runs governed, auditable, resumable investigations.
**Agent = Model + Harness**: the model reasons; the harness decides what the
model sees, which tools exist, what is allowed, when to stop and what is
recorded. The build spec is the source of truth; this page tracks what exists.

## Layers

```
          alerts / analysts
                 |
        Agentic Gateway  (create / cancel / inspect runs, quotas)      Phase 3
                 |
   Intake API -> Orchestrator  -> roles: triage, investigation,       Phase 5
                 |                 verdict validation, communication
              Harness loop  (context, guards, policy, budgets,          Phase 2
                 |           checkpoints, termination)
        +--------+---------+
   LLM Gateway        Tool Gateway / MCP Gateway                        Phase 3-4
        |                  |
   LLMClient          tools -> RiskPulse, SIEM, EDR, CTI ...
   (FakeLLM, Bedrock)

   cross-cutting: common/ (ids, clock, errors, settings, tenancy, redaction)
                  contracts/ (versioned Pydantic records)
                  audit/ (per-tenant hash chain)
```

## Built in Phase 1 (foundation)

| Package | What it gives later phases |
|---|---|
| `common/ids.py` | Prefixed ULIDs (`run_`, `tsk_`, `apr_` ...) via injectable `IdFactory` |
| `common/clock.py` | `Clock` protocol; `FrozenClock` for deterministic tests |
| `common/errors.py` | Retryable vs terminal taxonomy; unknown = terminal |
| `common/settings.py` | `SECURADO_*` env settings; Bedrock region pin, cross-region blocked |
| `common/tenancy.py` | Explicit `TenantContext`; fail-closed `require_tenant`; scoped keys |
| `common/redaction.py` | Secret/PII scrubbing before data leaves the boundary |
| `common/canonical.py` | Canonical JSON + SHA-256 used by args hashes and audit |
| `contracts/` | Envelope (id, tenant, schema_version, UTC time), Incident, CaseRef, EvidenceRef, Hypothesis, Task/Budget, Run state machine + fencing, ToolCall/ToolResult, ApprovalRequest, ActionRecord, AuditEvent |
| `audit/` | Hash chain, `verify_chain`, in-memory and Postgres sinks (DB-enforced append-only) |
| `gateways/llm/` | `LLMClient` protocol and scripted `FakeLLM` |
| `riskpulse_client/` | `RiskPulseClient` protocol and tenant-scoped idempotent mock |

## Built in Phase 2 (harness core)

| Package | What it gives |
|---|---|
| `harness/tracing.py` | Tenant- and run-scoped OTel spans, redacted attributes, OTLP export to Langfuse |
| `common/logging.py` | structlog JSON logs with tenant, run, trace and span ids |
| `harness/budgets.py` | Per-run limits, output-token cap, Decimal pricing, per-tenant daily ledger |
| `harness/state.py` | Checkpointed execution state: steps, tool records, evidence ids, usage |
| `harness/termination.py` | Stop checks: cancel, final answer, budget, repeated call, no new evidence |
| `harness/context.py` | Layered system prompt, untrusted-data wrapping, compaction, role profiles (`configs/agents/`) |
| `executor/` | `DurableExecutor` interface, pure lease/fencing rules (`core.py`), in-memory and Postgres executors (row locks, `SKIP LOCKED`, fencing compare-and-swap) |
| `harness/loop.py` | The agent loop: context, LLM Gateway, policy per tool call, Tool Gateway with fencing token, checkpoint, audit and spans every step |
| `gateways/tool/interface.py` | The `ToolGateway` protocol the loop calls |
| `harness/policy.py` | Default-deny policy engine over `configs/policies/*.yaml`, most-restrictive combination, code floors |

## Built in Phase 3 (gateways)

| Package | What it gives |
|---|---|
| `gateways/tool/registry.py`, `configs/tools/` | Reviewed tool manifests: version, risk class, JSON Schemas, scopes, roles, limits (ADR-0008) |
| `gateways/tool/gateway.py` | `RegistryToolGateway`: tenant, fencing, authz, schemas, rate limit, write idempotency, timeouts, output limits, audit (ADR-0009) |
| `gateways/tool/idempotency.py`, `ratelimit.py`, `adapter.py` | Idempotency store, token-bucket limiter, `ToolAdapter` protocol |
| `tools/mock/`, `configs/mock/` | Mock adapters for all 17 tools: fixture reads, RiskPulse case tools, recording action backend |
| `gateways/llm/gateway.py`, `config.py`, `configs/llm/` | Tier routing, fallback, retries with backoff, timeouts, redaction, per-tenant limit, prices, hash-only logs (ADR-0010) |
| `gateways/agentic/` | FastAPI create / inspect / cancel / SSE for runs, token to tenant and scopes, quotas (ADR-0011) |
| `runtime/local.py` | Composition root wiring the real harness and all three gateways over in-memory stores and mocks |

## Built in Phase 4 (approvals and MCP)

| Package | What it gives |
|---|---|
| `approvals/` | Approval and action stores (memory, Postgres), `ApprovalGate` checked by the Tool Gateway (ADR-0012, ADR-0014) |
| `harness/approvals.py` | `ApprovalService`: open, decide (two-person, separation of duties), expire, resume parked runs (ADR-0013) |
| `harness/loop.py` | Parks runs on `REQUIRE_APPROVAL`, runs the exact approved call on resume, approval wait excluded from wall time |
| `gateways/agentic/approvals_api.py` | List, read and decide approvals over HTTP (ADR-0015) |
| `gateways/mcp/server.py`, `dispatch.py` | MCP server: sessions are leased runs, tools via profile allow-list, policy, approvals, Tool Gateway (ADR-0016) |
| `gateways/mcp/client.py`, `configs/mcp/` | MCP client: allow-listed servers, pinned schemas, external tools as untrusted Tool Gateway tools (ADR-0017) |

## Built in Phase 5 (orchestrator and roles)

| Package | What it gives |
|---|---|
| `configs/agents/`, `harness/verification.py` | Four role profiles; delegated tasks end with schema-checked JSON citing only their own evidence (ADR-0018) |
| `orchestrator/workflow.py`, `conditions.py`, `functions.py`, `configs/workflows/` | Reviewed YAML workflows with load-time graph checks, declarative branches, pure steps (ADR-0019) |
| `executor/` | Parent runs wait for child runs (WAITING_CHILDREN), children wake the parent (ADR-0020) |
| `orchestrator/delegation.py`, `reconcile.py` | Child run per node and visit, delegation and cost caps, verdict reconciliation (ADR-0021) |
| `orchestrator/graph.py`, `actions.py`, `runner.py`, `state.py` | LangGraph routing replayed per lease over memoised results in our checkpoint; parks on children or review; verdict proposal (ADR-0022) |
| `runtime/worker.py` | Leases runs and sends them to the orchestrator or the harness |
| `orchestrator/intake.py`, `gateways/agentic/intake_api.py`, `hypotheses/` | Incident intake API, progress view, Hypothesis Engine stub (ADR-0023) |
| `fixtures/use_cases/`, `tests/use_cases/` | Use cases 1 and 2 end to end, in memory and on Postgres |

See `docs/phase5-summary.md` for how a case flows and the known gaps.

## Built in Phase 6 (hardening)

| Package | What it gives |
|---|---|
| `harness/guardrails.py`, `harness/context.py` | Instruction-like untrusted text flagged and labelled, hidden characters stripped, secrets refused in write args (ADR-0024) |
| `fixtures/injection/`, `tests/injection/` | Prompt-injection corpus and a compromised model against every role (ADR-0024) |
| `tests/isolation/` | Second tenant probes every route, service and store; foreign ids look unknown (ADR-0025) |
| `tests/drills/` | Worker crashes, model outage, tool timeouts, RiskPulse down (ADR-0026) |
| `tests/load/` | Many tenants and competing workers on simulated time, `make load` (ADR-0027) |
| `evals/`, `src/securado/evals/` | Fixed dataset scored with thresholds per model profile, `make eval` (ADR-0028) |
| `audit/verify_job.py` | Incremental and full audit chain checks per tenant with anchors and an alert, `make audit-verify` (ADR-0029) |

See `docs/phase6-summary.md` for what the hardening found and the known gaps.

## Key rules (see CLAUDE.md)

1. The model proposes; only the policy engine allows. Default deny.
2. RiskPulse owns case truth; we keep `CaseRef` pointers and execution state.
3. No bypass of gateways, even in tests: fakes sit behind the real interfaces.
4. `tenant_id` everywhere; another tenant's data looks like missing data.
5. Every run is bounded (`Budget`) and fenced (`Run.fencing_token`).
6. Tool output, evidence and notes are untrusted data.

## Decisions

See `docs/decisions/`:
ADR-0001 durable executor, ADR-0002 ids and time injection,
ADR-0003 audit hash chain, ADR-0004 LLM data residency,
ADR-0005 own harness now and LangGraph for orchestration in Phase 5,
ADR-0006 tracing with OpenTelemetry and self-hosted Langfuse,
ADR-0007 policy combination and floors, ADR-0008 tool manifests,
ADR-0009 Tool Gateway checks, ADR-0010 LLM Gateway, ADR-0011 Agentic Gateway,
ADR-0012 approval and action stores, ADR-0013 approval service,
ADR-0014 approval enforcement, ADR-0015 approvals API, ADR-0016 MCP server,
ADR-0017 MCP client allow-list, ADR-0018 roles and verified output,
ADR-0019 workflow definitions, ADR-0020 parent and child runs,
ADR-0021 delegation and reconciliation, ADR-0022 orchestrator on LangGraph,
ADR-0023 incident intake and hypotheses,
ADR-0024 guardrails for untrusted text, ADR-0025 tenant isolation suite,
ADR-0026 failure drills, ADR-0027 load tests, ADR-0028 evals,
ADR-0029 audit verify job.
