"""Load on the Postgres executor and stores: workers really compete for leases (integration).

Needs SECURADO_DATABASE_URL. Truncates run and approval tables: test
database only.
"""

import secrets

import pytest
from load_driver import LoadConfig, run_load
from test_use_cases_postgres import DSN, postgres_options

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(not DSN, reason="SECURADO_DATABASE_URL not set"),
]


def test_competing_workers_on_postgres_stay_correct():
    cfg = LoadConfig(
        tenants=4, incidents_per_tenant=2, workers=6, tenant_prefix=f"p{secrets.token_hex(3)}-"
    )
    report, _, _ = run_load(cfg, postgres_options)
    assert report.problems == []
    assert report.outcomes == {"succeeded:true_positive": 8}
