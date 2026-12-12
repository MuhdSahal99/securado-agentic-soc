"""Prefixed ULID identifiers with an injectable factory.

Our own IDs look like ``run_01J...``. External IDs (e.g. RiskPulse) are opaque
strings and never pass through this module.
"""

from enum import StrEnum
from typing import Protocol

from ulid import ULID


class IdPrefix(StrEnum):
    RUN = "run"
    TASK = "tsk"
    APPROVAL = "apr"
    ACTION = "act"
    TOOL_CALL = "tcl"
    TOOL_RESULT = "tre"
    AUDIT = "aud"
    INCIDENT = "inc"
    EVIDENCE = "evd"
    HYPOTHESIS = "hyp"
    CHECKPOINT = "chk"
    CASE_REF = "csr"


class IdFactory(Protocol):
    def new(self, prefix: IdPrefix) -> str: ...


class UlidFactory:
    """Production factory: random, time-ordered ULIDs."""

    def new(self, prefix: IdPrefix) -> str:
        return f"{prefix.value}_{ULID()}"


class SequentialIdFactory:
    """Deterministic factory for tests: ids are ULIDs built from a counter."""

    def __init__(self, start: int = 1) -> None:
        self._next = start

    def new(self, prefix: IdPrefix) -> str:
        value = ULID.from_int(self._next)
        self._next += 1
        return f"{prefix.value}_{value}"


def parse_id(value: str, expected: IdPrefix) -> ULID:
    """Validate ``value`` has the expected prefix and a well-formed ULID body."""
    prefix, sep, body = value.partition("_")
    if not sep or prefix != expected.value:
        raise ValueError(f"expected a '{expected.value}_' id, got {value!r}")
    try:
        parsed: ULID = ULID.from_str(body)
    except ValueError as exc:
        raise ValueError(f"malformed ULID in id {value!r}") from exc
    return parsed
