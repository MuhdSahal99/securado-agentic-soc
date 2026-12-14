# Securado Agentic SOC Layer

Governed, auditable, resumable AI investigations for the Securado SOC.
Agent = Model + Harness: the model reasons, the harness controls context,
tools, permissions, budgets, stop conditions and audit.

## Quick start
```bash
cp .env.example .env
make install     # uv sync
make lint        # ruff + mypy --strict
make test        # unit tests, no infra needed
make dev         # optional: Postgres + Redis for integration tests
make eval        # score agent behaviour on the eval dataset
make load        # full load run with a JSON report
make audit-verify  # check every tenant's audit chain
```

## Claude on Amazon Bedrock (Phase 7)
The agent model is Claude Sonnet 5.5 on Bedrock in `us-east-1`, through the
US geography profile (ADR-0030). To use it:

```bash
uv sync --all-extras                     # includes the bedrock extra
export SECURADO_LLM_PROVIDER=bedrock
export SECURADO_BEDROCK_REGION=us-east-1
export SECURADO_BEDROCK_MODEL_ID=us.anthropic.claude-sonnet-5-5
export SECURADO_BEDROCK_ALLOW_CROSS_REGION=true   # US profile only; global never
export AWS_ACCESS_KEY_ID=... AWS_SECRET_ACCESS_KEY=...   # or a role / SECURADO_AWS_PROFILE
make eval EVAL_MODEL=bedrock             # first baseline on the real model
```

The AWS account needs model access for Claude Sonnet 5.5 in Bedrock.

## Layout
See `docs/architecture.md`. Decisions live in `docs/decisions/`,
open work in `docs/backlog.md`.

## Status
Phases 1 to 6 built: foundation, harness core, gateways, approvals and MCP,
orchestrator and roles, hardening (see `docs/phase6-summary.md`). Phase 7
(real integrations) has started: the Bedrock client is in (ADR-0030); the
real RiskPulse adapter waits on API access (B-002).
