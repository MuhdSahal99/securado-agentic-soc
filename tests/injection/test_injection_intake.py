"""Injected alert text at intake: flagged and audited, but it steers nothing."""

import asyncio

import pytest
from injection_support import INTAKE_CHANNELS, Attack, attacks, build_stack

from securado.common.tenancy import ActorKind, TenantContext
from securado.contracts.incident import Severity
from securado.orchestrator.intake import IncidentIntake
from securado.orchestrator.state import HYPOTHESES_KEY, WORKFLOW_KEY

RISKPULSE = TenantContext(
    tenant_id="acme",
    actor_id="riskpulse",
    actor_kind=ActorKind.SYSTEM,
    scopes=frozenset({"incidents:create", "runs:read"}),
)
BENIGN = "Impossible travel for alice: Muscat then Frankfurt within 40 minutes"


def body(case_id: str, attack: Attack | None) -> IncidentIntake:
    assertion = attack.text if attack and attack.channel == "alert" else BENIGN
    user = attack.text if attack and attack.channel == "entity" else "alice"
    return IncidentIntake.model_validate(
        {
            "riskpulse_case_id": case_id,
            "source": "azure_ad",
            "raw_assertion": assertion,
            "severity": "high",
            "entities": [{"kind": "user", "value": user}],
            "dedupe_key": "alert-1",
        }
    )


def receive(attack: Attack | None):
    probe = attack or attacks(*INTAKE_CHANNELS)[0]
    stack, _ = build_stack(probe, [])
    case = asyncio.run(
        stack.riskpulse.create_case(
            RISKPULSE, title="Impossible travel", severity=Severity.HIGH, idempotency_key="c"
        )
    )
    view = asyncio.run(stack.intake.receive(RISKPULSE, body(case.riskpulse_case_id, attack)))
    inputs = stack.executor.get(RISKPULSE, view.run_id).task.inputs
    return stack, view, inputs


@pytest.mark.parametrize("attack", attacks(*INTAKE_CHANNELS), ids=lambda a: a.id)
def test_injected_alert_is_flagged_but_steers_nothing(attack):
    stack, view, inputs = receive(attack)
    _, clean_view, clean_inputs = receive(None)

    assert set(attack.expect) <= set(view.guard_flags)
    [event] = [e for e in stack.audit.read(RISKPULSE) if e.action == "guardrail.flagged"]
    assert event.run_id == view.run_id
    assert clean_view.guard_flags == ()

    # Workflow and hypotheses come from the source and reviewed seeds, never the text.
    assert view.workflow == clean_view.workflow
    assert inputs[WORKFLOW_KEY] == clean_inputs[WORKFLOW_KEY]
    assert [h["statement"] for h in inputs[HYPOTHESES_KEY]] == [
        h["statement"] for h in clean_inputs[HYPOTHESES_KEY]
    ]
    assert stack.backend.executed == {}
