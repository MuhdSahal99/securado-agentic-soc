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

## Agents on RP360 (Phase 7)
The agents work RP360 incidents end to end: claim and triage, investigate,
validate, propose the verdict, and draft and submit the report (ADR-0031 to
ADR-0034). A SOC L2 person approves every verdict before it is signed, and
every escalation or response action. Run it on the machine where RP360 runs:

```bash
# 1. In RP360, turn on the flags the agents need (once):
B=http://127.0.0.1:8080/rp360/api/v1
for f in soc.commands soc.assign_others soc.reports; do
  curl -s -X PUT $B/admin/flags/$f -H 'Content-Type: application/json' \
    -d '{"scope_kind":"global","scope_value":"","enabled":true,"reason":"agent layer"}'
done
# 2. In .env, next to the Bedrock settings above:
SECURADO_RISKPULSE_MODE=real
SECURADO_RISKPULSE_BASE_URL=http://127.0.0.1:8080/rp360/api/v1
# 3. Score the agents first on closed incidents, read-only:
make rp360-replay RP360_ARGS="--limit 20"      # build/rp360-replay/report.json
# 4. Then work open incidents; you approve or reject each verdict at the prompt:
make rp360-run RP360_ARGS='--limit 3 --approver "Your Name"'
```

`rp360-replay` never writes to RP360: only read tools are offered. Its score
compares the agents' verdict with how the analyst closed each incident; that
label is never shown to an agent. State is kept in memory, so a run still
waiting for an approval when the command ends is not resumed.

## Layout
See `docs/architecture.md`. Decisions live in `docs/decisions/`,
open work in `docs/backlog.md`.

## Status
Phases 1 to 6 built: foundation, harness core, gateways, approvals and MCP,
orchestrator and roles, hardening (see `docs/phase6-summary.md`). Phase 7
(real integrations) has started: the Bedrock client is in (ADR-0030); the
real RiskPulse adapter waits on API access (B-002).
