.PHONY: install dev test test-int lint fmt typecheck eval clean

install:
	uv sync --all-extras

dev:
	docker compose up -d postgres redis

test:
	uv run pytest -m "not integration and not e2e"

test-int:
	uv run pytest -m integration

lint:
	uv run ruff check src tests
	uv run ruff format --check src tests
	uv run mypy

fmt:
	uv run ruff format src tests
	uv run ruff check --fix src tests

typecheck:
	uv run mypy

eval:
	@echo "evals arrive in Phase 6 (see docs/backlog.md)"

clean:
	rm -rf .pytest_cache .mypy_cache .ruff_cache dist
