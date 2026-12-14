"""FastAPI surface of the Agentic Gateway (ADR-0011).

POST /v1/runs                 create (Idempotency-Key header required)
GET  /v1/runs/{run_id}        inspect
POST /v1/runs/{run_id}/cancel cancel (human override; fences the worker)
GET  /v1/runs/{run_id}/events server-sent events until the run ends
/v1/approvals/...             approval routes (approvals_api.py)
/v1/incidents, /v1/orchestrations/...  intake routes (intake_api.py)

Errors map from the error taxonomy to HTTP codes with a stable error code.
Another tenant's run is a plain 404.
"""

import asyncio
from collections.abc import AsyncIterator
from typing import Annotated

from fastapi import FastAPI, Header, Request, Response
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import Field

from securado.common.errors import (
    NotFoundError,
    PolicyDeniedError,
    RateLimitedError,
    SecuradoError,
    TenantIsolationError,
    UnauthenticatedError,
    ValidationFailedError,
)
from securado.common.tenancy import TenantContext
from securado.contracts.base import Contract
from securado.contracts.run import InvalidTransitionError
from securado.gateways.agentic.approvals_api import approvals_router
from securado.gateways.agentic.auth import Authenticator
from securado.gateways.agentic.intake_api import intake_router
from securado.gateways.agentic.service import AgenticGateway, CreateRunRequest, RunView, Sleep
from securado.harness.approvals import ApprovalService
from securado.orchestrator.intake import IntakeService

_STATUS: tuple[tuple[type[SecuradoError], int], ...] = (
    (UnauthenticatedError, 401),
    (PolicyDeniedError, 403),
    (NotFoundError, 404),
    (TenantIsolationError, 404),
    (InvalidTransitionError, 409),
    (ValidationFailedError, 422),
    (RateLimitedError, 429),
)


class CancelRequest(Contract):
    reason: str = Field(min_length=1, max_length=500)


def status_for(exc: SecuradoError) -> int:
    for kind, status in _STATUS:
        if isinstance(exc, kind):
            return status
    return 503 if exc.retryable else 500


def create_app(
    gateway: AgenticGateway,
    auth: Authenticator,
    sleep: Sleep = asyncio.sleep,
    approvals: ApprovalService | None = None,
    intake: IntakeService | None = None,
) -> FastAPI:
    app = FastAPI(title="Securado Agentic Gateway", version="0.1.0")
    if approvals is not None:
        app.include_router(approvals_router(approvals, auth))
    if intake is not None:
        app.include_router(intake_router(intake, auth))

    @app.exception_handler(SecuradoError)
    async def _error(_request: Request, exc: SecuradoError) -> JSONResponse:
        headers = {"Retry-After": "5"} if exc.retryable else None
        body = {"error": exc.code, "message": exc.message}
        return JSONResponse(status_code=status_for(exc), content=body, headers=headers)

    def caller(authorization: str | None) -> TenantContext:
        return auth.authenticate(authorization)

    @app.post("/v1/runs", response_model=RunView)
    def create_run(
        body: CreateRunRequest,
        response: Response,
        idempotency_key: Annotated[str, Header(min_length=1, max_length=200)],
        authorization: Annotated[str | None, Header()] = None,
    ) -> RunView:
        run, created = gateway.create(caller(authorization), body, idempotency_key)
        response.status_code = 201 if created else 200
        return run

    @app.get("/v1/runs/{run_id}", response_model=RunView)
    def get_run(run_id: str, authorization: Annotated[str | None, Header()] = None) -> RunView:
        return gateway.get(caller(authorization), run_id)

    @app.post("/v1/runs/{run_id}/cancel", response_model=RunView)
    def cancel_run(
        run_id: str, body: CancelRequest, authorization: Annotated[str | None, Header()] = None
    ) -> RunView:
        return gateway.cancel(caller(authorization), run_id, body.reason)

    @app.get("/v1/runs/{run_id}/events")
    def run_events(
        run_id: str, authorization: Annotated[str | None, Header()] = None
    ) -> StreamingResponse:
        ctx = caller(authorization)
        gateway.get(ctx, run_id)  # fail fast (401/403/404) before the stream starts

        async def stream() -> AsyncIterator[str]:
            async for item in gateway.watch(ctx, run_id, sleep):
                yield f"event: run\ndata: {item.model_dump_json()}\n\n"

        return StreamingResponse(stream(), media_type="text/event-stream")

    return app
