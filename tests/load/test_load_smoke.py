"""Small load runs on the in-memory stack: part of `make test` (spec section 12).

Correctness under concurrency, not speed: competing worker threads, many
tenants, simulated approvers. Every incident must reach its expected verdict
with exactly one executed response, every tenant's audit chain must verify,
and one tenant flooding the platform must not slow the others down.
"""

from load_driver import LoadConfig, run_load


def test_many_tenants_and_competing_workers_stay_correct():
    report, _, _ = run_load(LoadConfig(tenants=4, incidents_per_tenant=2, workers=4))
    assert report.problems == []
    assert report.outcomes == {"succeeded:true_positive": 8}
    assert set(report.sim_latency_by_tenant_max_s.values()) == {0.0}


def test_a_noisy_tenant_is_throttled_without_slowing_the_others():
    cfg = LoadConfig(tenants=4, incidents_per_tenant=1, workers=4, noisy_tenant_incidents=12)
    report, _, _ = run_load(cfg)
    assert report.problems == []
    noisy, *quiet = sorted(report.sim_latency_by_tenant_max_s.items())
    assert noisy[0] == "t000"  # the first tenant gets the extra incidents
    assert noisy[1] > 0  # its own rate limits made it wait
    assert {latency for _, latency in quiet} == {0.0}
