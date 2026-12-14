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
```

## Layout
See `docs/architecture.md`. Decisions live in `docs/decisions/`,
open work in `docs/backlog.md`.

## Status
Phases 1 to 5 built: foundation, harness core, gateways, approvals and MCP,
orchestrator and roles. Phase 5 is awaiting review (see
`docs/phase5-summary.md`); Phase 6 (hardening) has not started.
