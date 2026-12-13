# File manifest

Every file in the repo with a one-line purpose. **(P3)** marks files added in Phase 3, **(P4)** in Phase 4, **(P5)** in Phase 5.

## root

- `.env.example`: Documented environment variables, no secrets
- `.gitignore`: Ignored files
- `CLAUDE.md`: Repo rules and non-negotiables
- `Makefile`: install, fmt, lint, test, test-int targets
- `README.md`: Project overview and quick start
- `docker-compose.yml`: Local Postgres and Redis
- `pyproject.toml`: Dependencies and tool config (ruff, mypy, pytest)
- `uv.lock`: Locked dependency versions

## .github

- `.github/workflows/ci.yml`: CI: lint, unit tests, Postgres integration tests

## configs

- `configs/agents/communication.yaml` **(P5)**: Communication role profile: analyst summary and case note, no execution rights
- `configs/agents/investigation.yaml`: Investigation role profile (spec section 6). Versioned: bump version on any change
- `configs/agents/triage.yaml` **(P5)**: Triage role profile: classify, prioritise, build context; never response tools
- `configs/agents/verdict_validation.yaml` **(P5)**: Verdict Validation role profile: independently challenge a verdict and its citations
- `configs/hypotheses/seeds.yaml` **(P5)**: Hypothesis Engine stub: reviewed competing hypotheses per alert family (ADR-0023)
- `configs/llm/models.yaml` **(P3)**: LLM Gateway routing, limits and prices (ADR-0010)
- `configs/mcp/servers.yaml` **(P4)**: Allow-list of external MCP servers and pinned tool bindings (empty by default)
- `configs/mock/fixtures.yaml` **(P3)**: Fixture answers for mock read tools, per tenant. Test and local use only
- `configs/policies/default.yaml`: Default permission and approval policy (spec section 9)
- `configs/tools/enrichment.yaml` **(P3)**: Context and enrichment read tools (CTI, graph and ML start as tools, spec section 7)
- `configs/tools/evidence.yaml` **(P3)**: Evidence and case read tools. Reviewed manifests only (ADR-0008)
- `configs/tools/writes.yaml` **(P3)**: Write tools. All idempotent; the policy engine gates each call (configs/policies)
- `configs/workflows/malware_edr.yaml` **(P5)**: Use case 2 workflow: triage, host investigation and scope in parallel, validate, report
- `configs/workflows/suspicious_login.yaml` **(P5)**: Use case 1 workflow: triage, compromise vs travel, validation loop, review, report

## docs

- `docs/architecture.md`: Layers and what each phase built
- `docs/backlog.md`: Every open TODO with an id
- `docs/decisions/ADR-0001-durable-executor.md`: ADR-0001: Durable execution on our own Postgres state machine
- `docs/decisions/ADR-0002-ids-and-time-injection.md`: ADR-0002: Prefixed ULIDs and injected time
- `docs/decisions/ADR-0003-audit-hash-chain.md`: ADR-0003: Per-tenant hash-chained audit log
- `docs/decisions/ADR-0004-llm-data-residency.md`: ADR-0004: LLM provider and data residency
- `docs/decisions/ADR-0005-own-harness-langgraph-in-phase5.md`: ADR-0005: Own harness and executor now; LangGraph only for orchestration in Phase 5
- `docs/decisions/ADR-0006-tracing-opentelemetry-langfuse.md`: ADR-0006: Tracing with OpenTelemetry, exported to self-hosted Langfuse
- `docs/decisions/ADR-0007-policy-combination-and-floors.md`: ADR-0007: Policy rules combine most-restrictive-first, with code floors
- `docs/decisions/ADR-0008-tool-registry-manifests.md` **(P3)**: ADR-0008: Tools exist only through reviewed manifests
- `docs/decisions/ADR-0009-tool-gateway-checks.md` **(P3)**: ADR-0009: Tool Gateway check order, idempotency and failure shape
- `docs/decisions/ADR-0010-llm-gateway.md` **(P3)**: ADR-0010: LLM Gateway routing, retries, redaction and logging
- `docs/decisions/ADR-0011-agentic-gateway.md` **(P3)**: ADR-0011: Agentic Gateway API for run lifecycle
- `docs/decisions/ADR-0012-approval-and-action-stores.md` **(P4)**: ADR: approval and action stores
- `docs/decisions/ADR-0013-approval-service.md` **(P4)**: ADR: approval service (open, decide, expire, resume)
- `docs/decisions/ADR-0014-approval-enforcement.md` **(P4)**: ADR: approvals enforced in harness and Tool Gateway
- `docs/decisions/ADR-0015-approvals-api.md` **(P4)**: ADR: approvals HTTP API
- `docs/decisions/ADR-0016-mcp-server.md` **(P4)**: ADR: MCP server over the Tool Gateway
- `docs/decisions/ADR-0017-mcp-client-allow-list.md` **(P4)**: ADR: MCP client for allow-listed external servers
- `docs/decisions/ADR-0018-roles-and-verified-output.md` **(P5)**: ADR-0018: role profiles and verified JSON output for delegated tasks
- `docs/decisions/ADR-0019-workflow-definitions.md` **(P5)**: ADR-0019: workflow definitions in YAML with load-time graph checks
- `docs/decisions/ADR-0020-parent-child-runs.md` **(P5)**: ADR-0020: parent runs wait for child runs in the executor
- `docs/decisions/ADR-0021-delegation-and-reconciliation.md` **(P5)**: ADR-0021: delegation limits and verdict reconciliation
- `docs/decisions/ADR-0022-orchestrator-on-langgraph.md` **(P5)**: ADR-0022: orchestrator on LangGraph, replayed over our executor (no LangGraph checkpointer)
- `docs/decisions/ADR-0023-incident-intake-and-hypotheses.md` **(P5)**: ADR-0023: incident intake API and the Hypothesis Engine stub
- `docs/manifest.md` **(P3)**: This file: every file with its purpose
- `docs/phase5-summary.md` **(P5)**: Phase 5 summary: what was built, how a case flows, how to check it, known gaps

## fixtures

- `fixtures/incidents/impossible_travel.json`: Sample incident fixture
- `fixtures/use_cases/impossible_travel.yaml` **(P5)**: Use case 1 fixture: incident, case, expected verdict and scripted model replies per node
- `fixtures/use_cases/malware_on_host.yaml` **(P5)**: Use case 2 fixture: EDR alert with an injection attempt, expected verdict, scripted replies

## src

- `src/securado/__init__.py`: Securado agentic SOC layer
- `src/securado/approvals/__init__.py` **(P4)**: Approvals package exports
- `src/securado/approvals/gate.py` **(P4)**: ApprovalGate: Tool Gateway check that a high-risk call has a matching approval
- `src/securado/approvals/interface.py` **(P4)**: ApprovalStore and ActionStore protocols and shared rules
- `src/securado/approvals/memory.py` **(P4)**: In-memory approval and action stores
- `src/securado/approvals/postgres.py` **(P4)**: Postgres approval and action stores (row locks, unique keys)
- `src/securado/audit/__init__.py`: Append-only, per-tenant, hash-chained audit log
- `src/securado/audit/hashing.py`: Hashing for the audit chain
- `src/securado/audit/postgres.py`: PostgreSQL audit sink. Append-only is enforced by triggers in the database
- `src/securado/audit/writer.py`: AuditSink protocol, in-memory sink and chain verification
- `src/securado/common/__init__.py`: Shared building blocks: ids, clock, errors, settings, tenancy, redaction
- `src/securado/common/canonical.py`: Canonical JSON and hashing, so equal data always hashes the same
- `src/securado/common/clock.py`: Injectable time source. All datetimes are timezone-aware UTC
- `src/securado/common/errors.py`: Error taxonomy. Every error is either retryable or terminal
- `src/securado/common/ids.py`: Prefixed ULID identifiers with an injectable factory
- `src/securado/common/logging.py`: Structured JSON logs via structlog, correlated with OpenTelemetry traces
- `src/securado/common/redaction.py`: Secret and PII scrubbing before anything leaves the trust boundary
- `src/securado/common/settings.py`: Runtime settings, read from SECURADO_* environment variables only
- `src/securado/common/tenancy.py`: Explicit tenant context. Passed as a parameter; never stored globally
- `src/securado/contracts/__init__.py`: Versioned Pydantic contracts shared by every layer
- `src/securado/contracts/action.py`: ActionRecord: one response action, with separate requested / approved /
- `src/securado/contracts/approval.py`: ApprovalRequest: a human gate on a proposed action
- `src/securado/contracts/audit.py`: AuditEvent: one link in a per-tenant, append-only hash chain
- `src/securado/contracts/base.py`: Envelope: the fields every contract carries
- `src/securado/contracts/case.py`: CaseRef: a pointer to a RiskPulse case. RiskPulse owns the case truth
- `src/securado/contracts/evidence.py`: EvidenceRef: a pointer to evidence, never the bulk data itself
- `src/securado/contracts/hypothesis.py`: Hypothesis: a claim with evidence for and against. A proposal, not a finding
- `src/securado/contracts/incident.py`: Incident: an alert as received. raw_assertion is kept byte-for-byte
- `src/securado/contracts/run.py`: Run: execution state of a task, with a legal-transition state machine
- `src/securado/contracts/task.py`: Task: a bounded unit of work delegated to one role
- `src/securado/contracts/tool_call.py`: ToolCall and ToolResult: one request through the Tool Gateway and its outcome
- `src/securado/executor/__init__.py`: Durable execution: runs, leases, fencing, checkpoints (ADR-0001)
- `src/securado/executor/core.py`: Pure lease and fencing rules shared by every DurableExecutor implementation
- `src/securado/executor/interface.py`: DurableExecutor: the one owner of run lifecycle, leases and retries
- `src/securado/executor/memory.py`: In-memory DurableExecutor for unit tests and local dev. Same rules as Postgres
- `src/securado/executor/postgres.py`: PostgreSQL DurableExecutor: runs and checkpoints with row locks and fencing
- `src/securado/gateways/__init__.py`: Gateways: the only paths to models, tools, runs and MCP
- `src/securado/gateways/agentic/__init__.py` **(P3)**: Agentic Gateway: the only way to create, inspect, cancel and watch runs
- `src/securado/gateways/agentic/api.py` **(P3)**: FastAPI surface of the Agentic Gateway (ADR-0011)
- `src/securado/gateways/agentic/approvals_api.py` **(P4)**: HTTP routes to list, read and decide approvals
- `src/securado/gateways/agentic/auth.py` **(P3)**: Caller authentication for the Agentic Gateway
- `src/securado/gateways/agentic/intake_api.py` **(P5)**: Intake routes: POST /v1/incidents, GET /v1/orchestrations/{id} (ADR-0023)
- `src/securado/gateways/agentic/service.py` **(P3)**: Agentic Gateway service: run lifecycle on top of the durable executor
- `src/securado/gateways/llm/__init__.py`: LLM Gateway. Harness code calls the gateway, never an LLMClient directly
- `src/securado/gateways/llm/client.py`: Provider-agnostic LLM interface: request/response types and LLMClient
- `src/securado/gateways/llm/config.py` **(P3)**: LLM Gateway configuration from configs/llm/models.yaml (ADR-0010)
- `src/securado/gateways/llm/fake.py`: FakeLLM: a deterministic, scripted LLMClient for tests and dev
- `src/securado/gateways/llm/gateway.py`: LLM Gateway: the only path from harness code to a model (ADR-0010)
- `src/securado/gateways/mcp/__init__.py` **(P4)**: MCP Gateway package
- `src/securado/gateways/mcp/client.py` **(P4)**: MCP client: allow-listed servers, pinned schemas, untrusted tool adapter
- `src/securado/gateways/mcp/dispatch.py` **(P4)**: Governed dispatcher: profile allow-list, policy, approvals, Tool Gateway
- `src/securado/gateways/mcp/server.py` **(P4)**: MCP server: authenticated sessions as leased runs
- `src/securado/gateways/tool/__init__.py`: Tool Gateway. Every tool call goes through it; Phase 3 builds the registry
- `src/securado/gateways/tool/adapter.py` **(P3)**: ToolAdapter: the backend behind one tool. Only the Tool Gateway calls it
- `src/securado/gateways/tool/gateway.py` **(P3)**: RegistryToolGateway: the only way a tool runs (spec section 8, ADR-0009)
- `src/securado/gateways/tool/idempotency.py` **(P3)**: Idempotency store for write tools: one execution per key, replay after
- `src/securado/gateways/tool/interface.py`: ToolGateway protocol: what the harness needs from the Tool Gateway
- `src/securado/gateways/tool/ratelimit.py` **(P3)**: Per-tenant, per-tool token bucket driven by the injected Clock
- `src/securado/gateways/tool/registry.py` **(P3)**: Tool registry: the approved tool manifests from configs/tools/*.yaml (ADR-0008)
- `src/securado/harness/__init__.py`: Agent harness: loop, context, budgets, termination, policy, tracing
- `src/securado/harness/approvals.py` **(P4)**: ApprovalService: open, decide, expire, resume parked runs
- `src/securado/harness/budgets.py`: Budgets: per-run limits from the Task's Budget, and per-tenant daily limits
- `src/securado/harness/context.py`: Context assembly: what the model sees on each step
- `src/securado/harness/loop.py`: The agent loop (spec section 6): one explicit, testable loop per run
- `src/securado/harness/policy.py`: Policy engine: the only component that can ALLOW a proposed action
- `src/securado/harness/state.py`: Harness execution state: what a checkpoint holds for one run
- `src/securado/harness/termination.py`: Stop conditions, checked after every step and before every model call
- `src/securado/harness/tracing.py`: Run tracing on OpenTelemetry, exported over OTLP/HTTP to Langfuse (ADR-0006)
- `src/securado/harness/verification.py` **(P5)**: Final-answer checks for delegated tasks: role output schema and evidence citations
- `src/securado/hypotheses/__init__.py` **(P5)**: Hypothesis Engine package
- `src/securado/hypotheses/engine.py` **(P5)**: HypothesisEngine protocol and the seed-based stub; never reads alert text
- `src/securado/orchestrator/__init__.py` **(P5)**: Orchestrator package: workflows, delegation, reconciliation, LangGraph rounds
- `src/securado/orchestrator/actions.py` **(P5)**: What graph nodes call back into: child runs, reviews, llm nodes; memoised per node and visit
- `src/securado/orchestrator/conditions.py` **(P5)**: Declarative branch conditions over workflow state (no eval)
- `src/securado/orchestrator/delegation.py` **(P5)**: Agent node to bounded child run (idempotent per node and visit), and reading results back
- `src/securado/orchestrator/functions.py` **(P5)**: Deterministic workflow steps (pure functions over state)
- `src/securado/orchestrator/graph.py` **(P5)**: Workflow compiled to a LangGraph graph: fan-out, joins, branches, loops; no checkpointer
- `src/securado/orchestrator/intake.py` **(P5)**: IntakeService: alert on a RiskPulse case to one orchestrator run; orchestration view
- `src/securado/orchestrator/reconcile.py` **(P5)**: Reconciliation into one proposed case verdict; delegation and cost limits
- `src/securado/orchestrator/runner.py` **(P5)**: Orchestrator: plays rounds per lease, parks on children or review, finishes with a verdict
- `src/securado/orchestrator/state.py` **(P5)**: OrchestratorState: the checkpointed memo of child runs, approvals and llm answers
- `src/securado/orchestrator/workflow.py` **(P5)**: Workflow and node models, graph checks, loader and catalog
- `src/securado/riskpulse_client/__init__.py`: RiskPulse domain API client. The anti-corruption layer: RiskPulse field
- `src/securado/riskpulse_client/interface.py`: RiskPulse client interface, in our own normalized terms
- `src/securado/riskpulse_client/mock.py`: In-memory RiskPulse mock. Tenant-scoped and idempotent, like the real API
- `src/securado/runtime/__init__.py` **(P3)**: Composition roots: wire real components behind their interfaces
- `src/securado/runtime/local.py` **(P3)**: Local stack: the real harness and all three gateways over in-memory stores and mock tools
- `src/securado/runtime/worker.py` **(P5)**: Worker: leases runs, sends orchestrator runs to the orchestrator and others to the harness
- `src/securado/tools/__init__.py` **(P3)**: Tool backends package
- `src/securado/tools/mock/__init__.py` **(P3)**: Mock tool adapters for every manifest in configs/tools (Phase 3 batch 3)
- `src/securado/tools/mock/fixtures.py` **(P3)**: Fixture data for mock read tools, per tenant (configs/mock/fixtures.yaml)
- `src/securado/tools/mock/reads.py` **(P3)**: Fixture-backed adapters for read tools, and RiskPulse-backed case reads
- `src/securado/tools/mock/writes.py` **(P3)**: Mock write tools that dedupe on idempotency key and refuse stale fencing tokens

## tests

- `tests/acceptance/test_phase3_gateways.py` **(P3)**: Phase 3 acceptance (spec section 12): schema, authz, idempotency and fencing end to end
- `tests/acceptance/test_phase4_approvals.py` **(P4)**: Phase 4 acceptance: destructive tools never run without approval
- `tests/approvals/conftest.py` **(P4)**: Approval store fixtures
- `tests/approvals/store_contract.py` **(P4)**: Behaviour every approval/action store must have
- `tests/approvals/test_memory_stores.py` **(P4)**: Store contract on in-memory stores
- `tests/approvals/test_postgres_stores.py` **(P4)**: Store contract on Postgres, plus concurrent approvers (integration)
- `tests/audit/conftest.py`: Audit test fixtures
- `tests/audit/test_audit_chain.py`: Hash-chain sealing and verification tests
- `tests/audit/test_postgres_sink.py`: Integration tests: need a Postgres at SECURADO_DATABASE_URL (see `make dev`)
- `tests/common/test_clock.py`: Clock tests
- `tests/common/test_errors.py`: Error taxonomy tests
- `tests/common/test_ids.py`: Prefixed ULID tests
- `tests/common/test_logging.py`: Structured logging tests
- `tests/common/test_redaction.py`: Redaction rule tests
- `tests/common/test_settings.py`: Settings and residency guard tests
- `tests/common/test_tenancy.py`: TenantContext tests
- `tests/contracts/conftest.py`: Contract test fixtures
- `tests/contracts/test_base_and_incident.py`: Envelope and incident contract tests
- `tests/contracts/test_case_evidence_hypothesis.py`: Case, evidence and hypothesis contract tests
- `tests/contracts/test_run.py`: Run state machine and fencing tests
- `tests/contracts/test_tool_approval_action_audit.py`: Tool call, approval, action and audit contract tests
- `tests/executor/conftest.py`: Executor fixtures (memory and Postgres)
- `tests/executor/executor_contract.py`: Behaviour every DurableExecutor must have. Run against each implementation
- `tests/executor/test_memory_executor.py`: The shared executor contract, run against InMemoryExecutor
- `tests/executor/test_postgres_executor.py`: The shared executor contract against Postgres, plus concurrency checks
- `tests/gateways/test_agentic_gateway.py` **(P3)**: Agentic Gateway API tests (auth, scopes, quotas, idempotency, SSE)
- `tests/gateways/test_approval_gate.py` **(P4)**: ApprovalGate tests through the Tool Gateway
- `tests/gateways/test_approvals_api.py` **(P4)**: Approvals API tests
- `tests/gateways/test_fake_llm.py`: FakeLLM tests
- `tests/gateways/test_llm_gateway.py` **(P3)**: LLM Gateway tests (routing, retries, fallback, redaction, logs)
- `tests/gateways/test_mcp_client.py` **(P4)**: MCP client tests against a real external MCP server
- `tests/gateways/test_mcp_server.py` **(P4)**: MCP server tests over a real MCP client session
- `tests/gateways/test_mock_tools.py` **(P3)**: Every manifest tool, through the real RegistryToolGateway, backed by mocks
- `tests/gateways/test_tool_gateway.py` **(P3)**: Tool Gateway tests (schema, authz, idempotency, fencing, limits)
- `tests/gateways/test_tool_registry.py` **(P3)**: Tool registry and manifest validation tests
- `tests/gateways/tool_support.py` **(P3)**: Builds a real RegistryToolGateway over in-memory stores and scripted adapters
- `tests/harness/acceptance_suite.py`: Phase 2 acceptance (spec section 12), run against every DurableExecutor
- `tests/harness/conftest.py`: Harness fixtures
- `tests/harness/fakes.py`: Fake Tool Gateway behind the real ToolGateway protocol
- `tests/harness/loop_support.py`: Wires a real AgentHarness to fakes behind the real interfaces
- `tests/harness/policy_strategies.py`: Hypothesis strategies for policy property tests
- `tests/harness/test_acceptance_memory.py`: Phase 2 acceptance suite on the in-memory executor
- `tests/harness/test_acceptance_postgres.py`: Phase 2 acceptance suite on the Postgres executor (integration)
- `tests/harness/test_approval_flow.py` **(P4)**: Approval flow through the real harness and gateways
- `tests/harness/test_approval_service.py` **(P4)**: ApprovalService tests
- `tests/harness/test_budgets.py`: Budget and ledger tests
- `tests/harness/test_context.py`: Context assembly tests
- `tests/harness/test_loop.py`: Agent loop tests
- `tests/harness/test_policy_engine.py`: Policy engine table tests
- `tests/harness/test_policy_properties.py`: Policy property tests (hypothesis)
- `tests/harness/test_termination.py`: Stop condition tests
- `tests/harness/test_tracing.py`: Tracing tests
- `tests/harness/test_verification.py` **(P5)**: Final-answer schema and citation checks
- `tests/hypotheses/test_engine.py` **(P5)**: Hypothesis Engine stub: seeds by source, tenant checks, bad config
- `tests/orchestrator/conftest.py` **(P5)**: Orchestrator test fixtures
- `tests/orchestrator/orchestrator_support.py` **(P5)**: Shared profiles and workflow catalog for orchestrator tests
- `tests/orchestrator/test_conditions.py` **(P5)**: Branch condition evaluation
- `tests/orchestrator/test_delegation.py` **(P5)**: Delegation to child runs and reading their verified output
- `tests/orchestrator/test_graph.py` **(P5)**: LangGraph graph: fan-out, joins, branches, loops, waits, halts, determinism
- `tests/orchestrator/test_intake.py` **(P5)**: Intake service and HTTP routes: dedupe, case checks, scopes, quota, progress view
- `tests/orchestrator/test_reconcile.py` **(P5)**: Verdict reconciliation rules
- `tests/orchestrator/test_runner.py` **(P5)**: Orchestrator rounds on the local stack: waits, reviews, limits, failures, worker
- `tests/orchestrator/test_workflow.py` **(P5)**: Workflow loading and graph checks
- `tests/riskpulse/test_mock_riskpulse.py`: Mock RiskPulse tests
- `tests/test_smoke.py`: Import smoke test
- `tests/use_cases/test_fixtures.py` **(P5)**: Use-case fixtures are valid, route correctly and have mock tool answers
- `tests/use_cases/test_use_cases.py` **(P5)**: Use cases 1 and 2 end to end on the in-memory stack
- `tests/use_cases/test_use_cases_postgres.py` **(P5)**: Use cases 1 and 2 end to end on Postgres stores (integration)
- `tests/use_cases/use_case_suite.py` **(P5)**: The end-to-end scenario and its checks, shared by both backends
- `tests/use_cases/use_case_support.py` **(P5)**: Use-case loader and the node-scripted fake model
