"""Fault injection for failure drills, behind the real interfaces.

`FaultyLLM` sits in front of the scripted model as the LLMClient the LLM
Gateway calls; `CrashingBackend` is the mock action backend; `FaultyAdapter`
wraps a tool adapter. `Crash` stands for the worker process dying: it is a
BaseException, so none of our error handling catches it, and the run's lease
is simply left behind until it expires.
"""

import asyncio
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any

from securado.common.tenancy import TenantContext
from securado.contracts.tool_call import ToolCall
from securado.executor.interface import DEFAULT_LEASE_SECONDS
from securado.gateways.llm.client import LLMRequest, LLMResponse
from securado.gateways.tool.adapter import AdapterOutput, ToolAdapter
from securado.tools.mock import MockActionBackend

LEASE_EXPIRY = timedelta(seconds=DEFAULT_LEASE_SECONDS + 1)


class Crash(BaseException):
    """The worker process died here."""


class FaultyLLM:
    """An LLMClient that can crash the worker, fail a number of calls, or be down."""

    def __init__(self, inner: Any) -> None:
        self.inner = inner
        self.calls = 0
        self.crash_at: set[int] = set()
        self.fail_next: list[Exception] = []
        self.down: Exception | None = None

    @property
    def requests(self) -> list[LLMRequest]:
        return self.inner.requests

    async def complete(self, request: LLMRequest) -> LLMResponse:
        self.calls += 1
        if self.calls in self.crash_at:
            raise Crash
        if self.down is not None:
            raise self.down
        if self.fail_next:
            raise self.fail_next.pop(0)
        return await self.inner.complete(request)


@dataclass
class CrashingBackend(MockActionBackend):
    """Dies once right after the side effect happened, before anyone recorded it."""

    crash_after_execute: int = 0
    _crashed: int = field(default=0)

    def execute(self, ctx: TenantContext, call: ToolCall) -> tuple[bool, str]:
        result = super().execute(ctx, call)
        if self._crashed < self.crash_after_execute:
            self._crashed += 1
            raise Crash
        return result


@dataclass
class FaultyAdapter:
    """A tool adapter that times out or fails a number of times, or always."""

    inner: ToolAdapter
    fail_next: list[BaseException] = field(default_factory=list)
    always: BaseException | None = None
    calls: int = 0

    async def run(self, ctx: TenantContext, call: ToolCall) -> AdapterOutput:
        self.calls += 1
        if self.always is not None:
            raise self.always
        if self.fail_next:
            raise self.fail_next.pop(0)
        return await self.inner.run(ctx, call)


def hung() -> TimeoutError:
    """What asyncio.timeout raises in the Tool Gateway when an adapter hangs."""
    return TimeoutError()


class Drive:
    """Drive workers like a fleet.

    When a worker dies or leaves a run for a retry, its lease is not renewed;
    once it expires another worker picks the run up from its last checkpoint.
    Stops when two passes after a lease expiry claim nothing (a run failed at
    claim time can wake its parent during the first).
    """

    def __init__(self, max_passes: int = 60) -> None:
        self.max_passes = max_passes
        self.crashes = 0
        self.leases = 0
        self.workers = 0

    def __call__(self, stack: Any) -> None:
        advanced = False
        idle = 0
        for _ in range(self.max_passes):
            self.workers += 1
            worker = stack.worker(f"drill-worker-{self.workers}")
            try:
                claimed = asyncio.run(self._pass(stack, worker))
            except Crash:
                self.crashes += 1
                stack.clock.advance(LEASE_EXPIRY)
                advanced, idle = True, 0
                continue
            if claimed:
                advanced, idle = False, 0
                continue
            idle += 1
            if advanced and idle >= 2:
                return
            if not advanced:
                stack.clock.advance(LEASE_EXPIRY)
                advanced, idle = True, 0
        raise AssertionError("drill did not settle")

    async def _pass(self, stack: Any, worker: Any) -> int:
        claimed = 0
        while (lease := stack.executor.acquire(worker.worker_id)) is not None:
            claimed += 1
            self.leases += 1
            await worker.drive(lease)
        return claimed


def start(name: str, *, wrap_client: Any = None, make_options: Any = None) -> tuple[Any, Any, str]:
    """Open the use case's case and send its alert; returns (stack, intake view, case id)."""
    from use_case_suite import RISKPULSE  # noqa: PLC0415 - tests/use_cases on sys.path
    from use_case_support import (  # noqa: PLC0415
        intake_body,
        load_use_case,
        open_case,
        use_case_stack,
    )

    use_case = load_use_case(name)
    stack, _ = use_case_stack(use_case, make_options, None, wrap_client)
    case_id = open_case(stack, RISKPULSE, use_case)
    view = asyncio.run(stack.intake.receive(RISKPULSE, intake_body(use_case, case_id)))
    return stack, view, case_id


def wrapper(configure: Any) -> tuple[Any, list[FaultyLLM]]:
    """A wrap_client that builds one FaultyLLM and lets the test configure it."""
    built: list[FaultyLLM] = []

    def wrap(client: Any) -> FaultyLLM:
        faulty = FaultyLLM(client)
        configure(faulty)
        built.append(faulty)
        return faulty

    return wrap, built


@dataclass
class TimesOutAfterRunning:
    """A write adapter whose side effect happens, then the reply is lost (timeout)."""

    inner: ToolAdapter
    times: int = 1
    calls: int = 0

    async def run(self, ctx: TenantContext, call: ToolCall) -> AdapterOutput:
        self.calls += 1
        output = await self.inner.run(ctx, call)
        if self.calls <= self.times:
            raise hung()
        return output


def only(tool: str, make: Any) -> Any:
    """A LocalOptions.wrap_adapter that wraps one tool's adapter with ``make(adapter)``."""
    made: dict[str, Any] = {}

    def wrap(name: str, adapter: ToolAdapter) -> ToolAdapter:
        if name != tool:
            return adapter
        made[name] = make(adapter)
        return made[name]  # type: ignore[no-any-return]

    wrap.made = made  # type: ignore[attr-defined]
    return wrap
