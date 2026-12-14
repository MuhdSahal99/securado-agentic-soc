"""Load the use-case fixtures in fixtures/use_cases/ (spec section 10).

The case model and the scripted model live in securado.evals, shared with `make eval`.
"""

import asyncio
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from securado.common.clock import FrozenClock
from securado.common.ids import IdFactory, SequentialIdFactory
from securado.common.tenancy import TenantContext
from securado.contracts.incident import Severity
from securado.evals.dataset import EvalCase, load_case
from securado.evals.scripted import NodeScriptedLLM
from securado.harness.tracing import in_memory_tracer
from securado.orchestrator.intake import IncidentIntake
from securado.runtime.local import LocalOptions, build_local_stack

ROOT = Path(__file__).resolve().parents[2]
USE_CASES = ROOT / "fixtures" / "use_cases"


UseCase = EvalCase


def load_use_case(name: str) -> UseCase:
    return load_case(USE_CASES / f"{name}.yaml")


def all_use_cases() -> list[UseCase]:
    return [load_use_case(p.stem) for p in sorted(USE_CASES.glob("*.yaml"))]


def use_case_stack(
    use_case: UseCase,
    make_options: Callable[[Any, Any], LocalOptions] | None = None,
    ids: IdFactory | None = None,
    wrap_client: Callable[[Any], Any] | None = None,
) -> Any:
    """The local stack with a node-scripted model. ``make_options(ids, clock)``
    can swap in other stores (e.g. Postgres); ``wrap_client`` can put a
    fault-injecting client in front of the scripted model (drills)."""
    tracer, _ = in_memory_tracer()
    ids = ids or SequentialIdFactory()
    clock = FrozenClock(datetime(2026, 6, 1, 9, tzinfo=UTC))

    async def sleep(_s: float) -> None:
        return None

    client = NodeScriptedLLM(use_case)
    stack = build_local_stack(
        ROOT,
        client=wrap_client(client) if wrap_client else client,
        ids=ids,
        clock=clock,
        tracer=tracer,
        sleep=sleep,
        options=make_options(ids, clock) if make_options else None,
    )
    client.stack = stack
    return stack, client


def open_case(stack: Any, ctx: TenantContext, use_case: UseCase) -> str:
    case = stack.riskpulse.create_case(
        ctx,
        title=use_case.case["title"],
        severity=Severity(use_case.case["severity"]),
        idempotency_key=f"case:{use_case.name}",
    )
    return str(asyncio.run(case).riskpulse_case_id)


def intake_body(use_case: UseCase, case_id: str) -> IncidentIntake:
    return IncidentIntake.model_validate({**use_case.incident, "riskpulse_case_id": case_id})
