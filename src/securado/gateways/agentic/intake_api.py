"""Incident intake routes of the Agentic Gateway (ADR-0023).

POST /v1/incidents                    an alert on a RiskPulse case -> orchestrator run
GET  /v1/orchestrations/{run_id}      progress, child runs and the proposed verdict

Intake needs ``incidents:create``; reading needs ``runs:read``. A repeated
alert (same tenant and dedupe key) returns 200 with the existing run.
"""

from typing import Annotated

from fastapi import APIRouter, Header, Response

from securado.gateways.agentic.auth import Authenticator
from securado.orchestrator.intake import (
    IncidentIntake,
    IntakeService,
    IntakeView,
    OrchestrationView,
)


def intake_router(intake: IntakeService, auth: Authenticator) -> APIRouter:
    router = APIRouter()

    @router.post("/v1/incidents", response_model=IntakeView)
    async def receive_incident(
        body: IncidentIntake,
        response: Response,
        authorization: Annotated[str | None, Header()] = None,
    ) -> IntakeView:
        view = await intake.receive(auth.authenticate(authorization), body)
        response.status_code = 201 if view.created else 200
        return view

    @router.get("/v1/orchestrations/{run_id}", response_model=OrchestrationView)
    def get_orchestration(
        run_id: str, authorization: Annotated[str | None, Header()] = None
    ) -> OrchestrationView:
        return intake.orchestration(auth.authenticate(authorization), run_id)

    return router
