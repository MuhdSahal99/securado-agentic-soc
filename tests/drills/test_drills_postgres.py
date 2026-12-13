"""Crash drills on the Postgres executor and stores (integration).

Needs SECURADO_DATABASE_URL. Truncates run and approval tables: test
database only.
"""

import dataclasses

import pytest
from drill_support import CrashingBackend, Drive, wrapper
from test_use_cases_postgres import DSN, postgres_options
from use_case_suite import check_outcome, run_use_case

from securado.common.ids import UlidFactory

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(not DSN, reason="SECURADO_DATABASE_URL not set"),
]


@pytest.mark.parametrize("crash_at", [1, 3, 5, 8])
def test_crash_mid_investigation_on_postgres(crash_at):
    wrap, _ = wrapper(lambda f: f.crash_at.add(crash_at))
    drive = Drive()
    result = run_use_case(
        "impossible_travel", postgres_options, UlidFactory(), wrap_client=wrap, drive=drive
    )
    check_outcome(result)
    assert drive.crashes == 1


def test_crash_after_the_response_ran_on_postgres():
    backend = CrashingBackend(crash_after_execute=1)

    def options(ids, clock):
        return dataclasses.replace(postgres_options(ids, clock), backend=backend)

    drive = Drive()
    result = run_use_case("malware_on_host", options, UlidFactory(), drive=drive)
    check_outcome(result)
    assert drive.crashes == 1
