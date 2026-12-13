"""Branch conditions for workflows: small, declarative, never ``eval``.

A condition compares a value from the workflow state, found by a dotted path
such as ``validation.agrees``, with a literal from the workflow file. ``all``
and ``any`` combine conditions. A missing path compares as missing, so only
``exists: false`` and ``ne`` can match it.
"""

import operator
from collections.abc import Mapping
from enum import StrEnum
from typing import Self

from pydantic import Field, JsonValue, model_validator

from securado.contracts.base import Contract

PATH_PATTERN = r"^[a-z][a-z0-9_]*(\.[a-z0-9_]+)*$"
_MISSING = object()


class Op(StrEnum):
    EQ = "eq"
    NE = "ne"
    IN = "in"
    GT = "gt"
    GTE = "gte"
    LT = "lt"
    LTE = "lte"
    EXISTS = "exists"


class Condition(Contract):
    path: str | None = Field(default=None, pattern=PATH_PATTERN)
    op: Op = Op.EQ
    value: JsonValue = None
    all: tuple["Condition", ...] = ()
    any: tuple["Condition", ...] = ()

    @model_validator(mode="after")
    def _one_form(self) -> Self:
        forms = sum((self.path is not None, bool(self.all), bool(self.any)))
        if forms != 1:
            raise ValueError("a condition has exactly one of: path, all, any")
        if self.op is Op.IN and not isinstance(self.value, list):
            raise ValueError("'in' needs a list value")
        if self.op is Op.EXISTS and not isinstance(self.value, bool):
            raise ValueError("'exists' needs true or false")
        return self


def lookup(state: Mapping[str, JsonValue], path: str) -> object:
    """The value at a dotted path, or a private MISSING marker."""
    current: object = state
    for part in path.split("."):
        if isinstance(current, Mapping) and part in current:
            current = current[part]
        elif isinstance(current, list) and part.isdigit() and int(part) < len(current):
            current = current[int(part)]
        else:
            return _MISSING
    return current


_ORDER = {Op.GT: operator.gt, Op.GTE: operator.ge, Op.LT: operator.lt, Op.LTE: operator.le}


def _number(value: object) -> float | None:
    if isinstance(value, int | float) and not isinstance(value, bool):
        return float(value)
    return None


def _ordered(op: Op, actual: object, expected: JsonValue) -> bool:
    left, right = _number(actual), _number(expected)
    return left is not None and right is not None and bool(_ORDER[op](left, right))


def _compare(op: Op, actual: object, expected: JsonValue) -> bool:
    if op is Op.EXISTS:
        return (actual is not _MISSING) == expected
    if op is Op.NE:
        return actual is _MISSING or actual != expected
    if actual is _MISSING:
        return False
    if op is Op.EQ:
        return actual == expected
    if op is Op.IN:
        return isinstance(expected, list) and actual in expected
    return _ordered(op, actual, expected)


def evaluate(condition: Condition, state: Mapping[str, JsonValue]) -> bool:
    if condition.all:
        return all(evaluate(c, state) for c in condition.all)
    if condition.any:
        return any(evaluate(c, state) for c in condition.any)
    if condition.path is None:
        return False
    return _compare(condition.op, lookup(state, condition.path), condition.value)
