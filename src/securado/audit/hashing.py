"""Hashing for the audit chain.

An event's hash covers every field except ``hash`` itself, serialized as
canonical JSON, so changing any field (including prev_hash) breaks the chain.
"""

from pydantic import JsonValue

from securado.common.canonical import sha256_hex
from securado.contracts.audit import AuditEvent

GENESIS_PLACEHOLDER = "0" * 64


def hash_payload(payload: JsonValue) -> str:
    """Only this digest is stored; the payload itself never enters the log."""
    return sha256_hex(payload)


def event_hash(event: AuditEvent) -> str:
    material: JsonValue = event.model_dump(mode="json", exclude={"hash"})
    return sha256_hex(material)


def seal(event: AuditEvent) -> AuditEvent:
    """Return the event with its ``hash`` field set to the computed hash."""
    return event.evolve(hash=event_hash(event))
