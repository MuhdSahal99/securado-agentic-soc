"""Incident: an alert as received. raw_assertion is kept byte-for-byte."""

from enum import StrEnum
from typing import ClassVar

from pydantic import Field

from securado.common.ids import IdPrefix
from securado.contracts.base import Contract, Envelope, UtcDatetime

MAX_RAW_ASSERTION = 256 * 1024


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class EntityKind(StrEnum):
    IP = "ip"
    HOST = "host"
    USER = "user"
    DOMAIN = "domain"
    URL = "url"
    EMAIL = "email"
    FILE_HASH = "file_hash"
    PROCESS = "process"


class Entity(Contract):
    kind: EntityKind
    value: str = Field(min_length=1, max_length=2048)


class Incident(Envelope):
    """Untrusted input: raw_assertion and entities are data, never instructions."""

    ID_PREFIX: ClassVar[IdPrefix] = IdPrefix.INCIDENT

    source: str = Field(min_length=1, max_length=200)
    raw_assertion: str = Field(min_length=1, max_length=MAX_RAW_ASSERTION)
    severity: Severity
    entities: tuple[Entity, ...] = ()
    dedupe_key: str = Field(min_length=1, max_length=512)
    occurred_at: UtcDatetime | None = None
