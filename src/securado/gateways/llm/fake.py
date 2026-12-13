"""FakeLLM: a deterministic, scripted LLMClient for tests and dev.

Each call to ``complete`` consumes the next scripted step: a response, or an
exception to simulate outages (e.g. UpstreamUnavailableError). Every request
is recorded so tests can assert what the model was shown.
"""

import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field

from pydantic import JsonValue

from securado.common.errors import TerminalError
from securado.gateways.llm.client import (
    LLMRequest,
    LLMResponse,
    StopReason,
    ToolUse,
    Usage,
)

FAKE_MODEL = "fake-llm-1"
_CHARS_PER_TOKEN = 4


class ScriptExhaustedError(TerminalError):
    code = "fake_llm_script_exhausted"


@dataclass(frozen=True)
class Say:
    text: str


@dataclass(frozen=True)
class CallTool:
    name: str
    arguments: dict[str, JsonValue] = field(default_factory=dict)
    text: str = ""


@dataclass(frozen=True)
class Fail:
    error: Exception


@dataclass(frozen=True)
class Reply:
    """A step computed from the request, e.g. to cite evidence ids it was shown."""

    fn: Callable[[LLMRequest], Say | CallTool]


Step = Say | CallTool | Fail | Reply
_EVIDENCE_ID_RE = re.compile(r"\bevd_[0-9A-HJKMNP-TV-Z]{26}\b")


def shown_evidence_ids(request: LLMRequest) -> list[str]:
    """Evidence ids in the request's messages, in first-seen order."""
    seen: dict[str, None] = {}
    for message in request.messages:
        seen.update(dict.fromkeys(_EVIDENCE_ID_RE.findall(message.content)))
    return list(seen)


def estimate_tokens(text: str) -> int:
    return max(1, len(text) // _CHARS_PER_TOKEN) if text else 0


class FakeLLM:
    def __init__(self, script: Iterable[Step]) -> None:
        self._script = list(script)
        self._tool_use_counter = 0
        self.requests: list[LLMRequest] = []

    @property
    def remaining(self) -> int:
        return len(self._script)

    async def complete(self, request: LLMRequest) -> LLMResponse:
        self.requests.append(request)
        if not self._script:
            raise ScriptExhaustedError("FakeLLM script has no more steps")
        step = self._script.pop(0)
        if isinstance(step, Fail):
            raise step.error
        if isinstance(step, Reply):
            return self._respond(request, step.fn(request))
        return self._respond(request, step)

    def _respond(self, request: LLMRequest, step: Say | CallTool) -> LLMResponse:
        tool_uses: tuple[ToolUse, ...] = ()
        if isinstance(step, CallTool):
            self._tool_use_counter += 1
            tool_uses = (
                ToolUse(
                    id=f"toolu_fake_{self._tool_use_counter}",
                    name=step.name,
                    arguments=step.arguments,
                ),
            )
        prompt = request.system + "".join(m.content for m in request.messages)
        return LLMResponse(
            content=step.text,
            tool_uses=tool_uses,
            stop_reason=StopReason.TOOL_USE if tool_uses else StopReason.END_TURN,
            usage=Usage(
                input_tokens=estimate_tokens(prompt),
                output_tokens=estimate_tokens(step.text),
            ),
            model=request.model or FAKE_MODEL,
        )
