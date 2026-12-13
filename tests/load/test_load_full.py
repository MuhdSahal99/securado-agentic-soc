"""Full-size load run: `make load` (memory) or `make load` with SECURADO_DATABASE_URL.

Sizes come from the environment (LOAD_TENANTS, LOAD_INCIDENTS, LOAD_WORKERS,
LOAD_NOISY). The report is written to build/load/report.json. Optional floors
fail the run: LOAD_MIN_INCIDENTS_PER_SECOND and LOAD_MAX_P95_MS.
"""

import os
import secrets
from pathlib import Path

import pytest
from load_driver import LoadConfig, run_load, tenant_ids
from test_use_cases_postgres import DSN, postgres_options

pytestmark = pytest.mark.load
REPORT = Path(__file__).resolve().parents[2] / "build" / "load" / "report.json"


def env_int(name: str, default: int) -> int:
    return int(os.environ.get(name, default))


def test_full_load():
    cfg = LoadConfig(
        tenants=env_int("LOAD_TENANTS", 25),
        incidents_per_tenant=env_int("LOAD_INCIDENTS", 4),
        workers=env_int("LOAD_WORKERS", 8),
        noisy_tenant_incidents=env_int("LOAD_NOISY", 20),
        wall_timeout_seconds=float(os.environ.get("LOAD_TIMEOUT", "900")),
        tenant_prefix=f"l{secrets.token_hex(3)}-",
    )
    report, _, _ = run_load(cfg, postgres_options if DSN else None)
    report.config["backend"] = "postgres" if DSN else "memory"
    report.write(REPORT)
    print(f"\nload report: {REPORT}")
    assert report.problems == []
    noisy = tenant_ids(cfg)[0]
    quiet = [v for t, v in report.sim_latency_by_tenant_max_s.items() if t != noisy]
    assert set(quiet) == {0.0}
    if floor := os.environ.get("LOAD_MIN_INCIDENTS_PER_SECOND"):
        assert report.incidents_per_second >= float(floor)
    if ceiling := os.environ.get("LOAD_MAX_P95_MS"):
        assert report.wall_latency_p95_ms <= float(ceiling)
