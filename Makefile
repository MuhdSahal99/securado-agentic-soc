.PHONY: install dev test test-int load lint fmt typecheck eval audit-verify rp360-run rp360-replay rp360-check clean

install:
	uv sync --all-extras

dev:
	docker compose up -d postgres redis

test:
	uv run pytest -m "not integration and not e2e and not load"

test-int:
	uv run pytest -m integration

# Full-size load run; uses Postgres when SECURADO_DATABASE_URL is set.
# Report: build/load/report.json. Sizes: LOAD_TENANTS, LOAD_INCIDENTS, LOAD_WORKERS, LOAD_NOISY.
load:
	uv run pytest tests/load -m load -s -q -p no:logging

lint:
	uv run ruff check src tests
	uv run ruff format --check src tests
	uv run mypy

fmt:
	uv run ruff format src tests
	uv run ruff check --fix src tests

typecheck:
	uv run mypy

# Evals (ADR-0028): the dataset in fixtures/use_cases and evals/cases, scored
# and gated by evals/thresholds.yaml. Report: build/eval/report.{json,md}.
# EVAL_MODEL=bedrock runs Claude Sonnet on Bedrock (ADR-0030).
EVAL_MODEL ?= scripted
eval:
	uv run python -m securado.evals --model $(EVAL_MODEL)

# Verify every tenant's audit chain since the last run (ADR-0029); needs
# SECURADO_DATABASE_URL. AUDIT_VERIFY_ARGS=--full re-checks from genesis.
audit-verify:
	uv run python -m securado.audit.verify_job $(AUDIT_VERIFY_ARGS)

# Agents on a real RP360 (ADR-0034); needs the RP360 and Bedrock settings in
# .env. RP360_ARGS e.g. --limit 3 --approver "Your Name" (run) or --limit 50 (replay).
rp360-run:
	uv run --env-file .env python -m securado.runtime.rp360_cli run $(RP360_ARGS)

rp360-replay:
	uv run --env-file .env python -m securado.runtime.rp360_cli replay $(RP360_ARGS)

# One short request to Claude on Bedrock; prints the provider's error if it fails.
rp360-check:
	uv run --env-file .env python -m securado.runtime.rp360_cli check

clean:
	rm -rf .pytest_cache .mypy_cache .ruff_cache dist
