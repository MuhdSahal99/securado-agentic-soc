"""Use cases 1 and 2 (spec section 10) end to end on the in-memory stack."""

import pytest
from use_case_suite import check_outcome, run_use_case


@pytest.mark.parametrize("name", ["impossible_travel", "malware_on_host"])
def test_use_case_end_to_end(name):
    check_outcome(run_use_case(name))
