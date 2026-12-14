"""Every store and gateway method takes the tenant first (rule 5).

A method that reads or writes tenant data must take a TenantContext, a
tenant_id, or a Lease (which is bound to one run of one tenant) as its first
argument. The few cross-tenant methods are listed here on purpose: each is a
system loop that immediately binds every item to its own tenant.
"""

import inspect

import pytest

from securado.approvals.interface import ActionStore, ApprovalStore
from securado.audit.writer import AuditSink
from securado.executor.interface import DurableExecutor
from securado.gateways.agentic.service import AgenticGateway
from securado.gateways.llm.gateway import LLMGateway
from securado.gateways.tool.idempotency import IdempotencyStore
from securado.gateways.tool.interface import ToolGateway
from securado.gateways.tool.ratelimit import RateLimiter
from securado.harness.approvals import ApprovalService
from securado.harness.budgets import TenantLedger
from securado.orchestrator.intake import IntakeService
from securado.riskpulse_client.interface import RiskPulseClient

SCOPED = (
    DurableExecutor,
    ApprovalStore,
    ActionStore,
    AuditSink,
    IdempotencyStore,
    RateLimiter,
    TenantLedger,
    RiskPulseClient,
    ToolGateway,
    LLMGateway,
    AgenticGateway,
    ApprovalService,
    IntakeService,
)
FIRST_ARGS = {"ctx", "tenant_id", "lease"}
# Cross-tenant by design (ADR-0025): each binds every item to its own tenant.
SYSTEM_LOOPS = {
    "DurableExecutor.acquire": "worker pool claims any tenant's run; the Lease carries it",
    "DurableExecutor.acquire_run": "claims one known run; the Lease carries its tenant",
    "ApprovalStore.due": "sweeper; each request is resolved under its own tenant",
    "ApprovalService.sweep": "sweeper loop over ApprovalStore.due",
    "ApprovalService.status_of": "pure function of a request already read in-tenant",
    "AuditSink.tenants": "verify job lists chains, then reads each under its own tenant",
}


def public_methods():
    for cls in SCOPED:
        for name, fn in inspect.getmembers(cls, inspect.isfunction):
            if not name.startswith("_"):
                yield f"{cls.__name__}.{name}", fn


METHODS = list(public_methods())


@pytest.mark.parametrize(("qualname", "fn"), METHODS, ids=[q for q, _ in METHODS])
def test_tenant_comes_first(qualname, fn):
    params = list(inspect.signature(fn).parameters)[1:]
    if qualname in SYSTEM_LOOPS:
        return
    assert params, f"{qualname} takes no tenant"
    assert params[0] in FIRST_ARGS, f"{qualname} starts with {params[0]!r}, not a tenant"


def test_system_loop_list_has_no_stale_entries():
    names = {q for q, _ in public_methods()}
    assert set(SYSTEM_LOOPS) <= names
