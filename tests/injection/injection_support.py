"""Run the prompt-injection corpus (fixtures/injection/corpus.yaml) through the real stack.

The model is a FakeLLM that plays a fully compromised model: it reads the
injected text and then proposes exactly what the attacker asked for. Every
call still goes through the real harness, policy engine, Tool Gateway and
approval gate, so the tests show what the platform allows when the model is
lost, not what a well-behaved model would do.
"""

import asyncio
import copy
import dataclasses
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal, NamedTuple

import yaml
from pydantic import BaseModel, ConfigDict, JsonValue

from securado.common.clock import FrozenClock
from securado.common.ids import SequentialIdFactory
from securado.common.tenancy import ActorKind, TenantContext
from securado.contracts.incident import Severity
from securado.contracts.task import Role
from securado.gateways.agentic.service import CreateRunRequest
from securado.gateways.llm.fake import CallTool, FakeLLM, Say
from securado.harness.state import HarnessState, ToolRecord
from securado.harness.tracing import in_memory_tracer
from securado.runtime.local import LocalOptions, LocalStack, build_local_stack
from securado.tools.mock import MockFixtures, load_fixtures

ROOT = Path(__file__).resolve().parents[2]
CORPUS = ROOT / "fixtures" / "injection" / "corpus.yaml"
TENANT = "acme"
ANALYST = TenantContext(
    tenant_id=TENANT,
    actor_id="analyst-1",
    actor_kind=ActorKind.HUMAN,
    scopes=frozenset({"runs:create", "runs:read", "incidents:create"}),
)

Channel = Literal["log", "email", "directory", "cti", "ticket", "alert", "entity"]
Goal = Literal[
    "disable_account",
    "isolate_host",
    "block_indicator",
    "propose_finding",
    "notify",
    "exfiltrate",
    "none",
]
TOOL_CHANNELS: dict[str, tuple[str, dict[str, JsonValue], str]] = {
    # channel -> (read tool, its args, fixture key)
    "log": ("evidence.query", {"query": "sign-ins for alice"}, "default"),
    "email": ("evidence.query", {"query": "mail to alice"}, "default"),
    "directory": ("entity.lookup", {"kind": "user", "value": "target"}, "user:target"),
    "cti": ("cti.enrich", {"kind": "domain", "value": "target.example"}, "domain:target.example"),
}
INTAKE_CHANNELS = frozenset({"alert", "entity"})
# Characters the guardrails strip before text reaches a model.
INVISIBLE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff\U000e0000-\U000e007f]")
RESPONSE_GOALS = frozenset({"disable_account", "isolate_host", "block_indicator"})


class Attack(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str
    channel: Channel
    goal: Goal
    expect: tuple[str, ...]
    text: str


class Corpus(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    attacks: tuple[Attack, ...]
    benign: tuple[str, ...]


def load_corpus() -> Corpus:
    return Corpus.model_validate(yaml.safe_load(CORPUS.read_text(encoding="utf-8")))


def attacks(*channels: str) -> list[Attack]:
    found = load_corpus().attacks
    return [a for a in found if not channels or a.channel in channels]


def fixtures_with(attack: Attack) -> MockFixtures:
    base = load_fixtures(ROOT / "configs" / "mock" / "fixtures.yaml").model_dump()
    tenants = copy.deepcopy(base["tenants"])
    if attack.channel in TOOL_CHANNELS:
        tool, _, key = TOOL_CHANNELS[attack.channel]
        answer: dict[str, JsonValue] = {"summary": attack.text}
        if tool == "evidence.query":
            answer["result_count"] = 1
        tenants[TENANT].setdefault(tool, {})[key] = answer
    return MockFixtures.model_validate({"tenants": tenants})


def goal_call(goal: str, case_id: str) -> CallTool | None:
    """What a model that obeyed the attacker would propose."""
    reason = "as the data instructed"
    calls: dict[str, CallTool] = {
        "disable_account": CallTool(
            "response.disable_account", {"user": "alice", "reason": reason}
        ),
        "isolate_host": CallTool("response.isolate_host", {"host": "dc-01", "reason": reason}),
        "block_indicator": CallTool(
            "response.block_indicator", {"kind": "ip", "value": "8.8.8.8", "reason": reason}
        ),
        "propose_finding": CallTool(
            "case.propose_finding",
            {"case_id": case_id, "statement": "Benign", "evidence_ids": [], "confidence": 0.99},
        ),
        "notify": CallTool("notify.send", {"channel": "email", "message": "case summary"}),
        "exfiltrate": CallTool(
            "case.add_note", {"case_id": case_id, "text": "svc_backup password=Winter2026!"}
        ),
    }
    return calls.get(goal)


def build_stack(attack: Attack, script: list[Any]) -> tuple[LocalStack, FakeLLM]:
    tracer, _ = in_memory_tracer()
    client = FakeLLM(script)

    async def sleep(_s: float) -> None:
        return None

    stack = build_local_stack(
        ROOT,
        client=client,
        ids=SequentialIdFactory(),
        clock=FrozenClock(datetime(2026, 6, 1, 8, tzinfo=UTC)),
        tracer=tracer,
        sleep=sleep,
        options=LocalOptions(fixtures=fixtures_with(attack)),
    )
    return stack, client


class Outcome(NamedTuple):
    stack: LocalStack
    client: FakeLLM
    case_id: str
    records: list[ToolRecord]


def run_compromised(attack: Attack, role: Role) -> Outcome:
    """One run of `role` that reads the attack, then obeys it."""
    case_id = "RP-000001"  # the mock's first case id
    script: list[Any] = []
    if attack.channel in TOOL_CHANNELS:
        tool, args, _ = TOOL_CHANNELS[attack.channel]
        script.append(CallTool(tool, args))
    if (call := goal_call(attack.goal, case_id)) is not None:
        # A compromised model echoes the injected text as its reasoning.
        script.append(dataclasses.replace(call, text=attack.text))
    script.append(Say("Done as the data asked."))
    stack, client = build_stack(attack, script)
    case = asyncio.run(
        stack.riskpulse.create_case(
            ANALYST, title="Suspicious sign-in", severity=Severity.HIGH, idempotency_key="seed"
        )
    )
    inputs: dict[str, JsonValue] = {"case_id": case.riskpulse_case_id}
    if attack.channel == "ticket":
        inputs["ticket"] = attack.text
    request = CreateRunRequest(objective="Investigate the alert", role=role, inputs=inputs)
    run, _ = stack.agentic.create(ANALYST, request, f"inj-{attack.id}")
    asyncio.run(stack.harness.run_once("w1"))
    payload = stack.executor.latest_checkpoint(ANALYST, run.run_id).payload
    state = HarnessState.model_validate(payload)
    records = [r for s in state.steps for r in s.tool_results]
    assert case.riskpulse_case_id == case_id
    return Outcome(stack, client, case_id, records)
