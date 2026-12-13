"""Tenant isolation across every surface, on the in-memory stack (rule 5)."""

import pytest
from isolation_suite import (
    HTTP_PROBES,
    SERVICE_PROBES,
    check_acme_untouched,
    check_empty_reads,
    check_http_lists,
    check_http_probe,
    check_service_probe,
)
from isolation_support import build_world


@pytest.fixture(scope="module")
def world():
    return build_world()


@pytest.mark.parametrize(
    ("method", "path", "kind", "body"),
    [p[1:] for p in HTTP_PROBES],
    ids=[p[0] for p in HTTP_PROBES],
)
def test_http_probe_looks_like_an_unknown_id(world, method, path, kind, body):
    check_http_probe(world, method, path, kind, body)
    check_acme_untouched(world)


def test_http_lists_show_nothing_of_acme(world):
    check_http_lists(world)


@pytest.mark.parametrize("name", SERVICE_PROBES)
def test_service_probe_is_not_found(world, name):
    check_service_probe(world, name)
    check_acme_untouched(world)


def test_reads_by_globex_are_empty(world):
    check_empty_reads(world)
    check_acme_untouched(world)
