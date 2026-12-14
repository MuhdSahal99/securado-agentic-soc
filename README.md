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

## Layout
See `docs/architecture.md`. Decisions live in `docs/decisions/`,
open work in `docs/backlog.md`.

## Status
Phases 1 to 6 built: foundation, harness core, gateways, approvals and MCP,
orchestrator and roles, hardening. Phase 6 is awaiting review (see
`docs/phase6-summary.md`); Phase 7 has not started.
