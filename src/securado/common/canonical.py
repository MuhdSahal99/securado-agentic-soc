"""Canonical JSON and hashing, so equal data always hashes the same."""

import hashlib
import json

from pydantic import JsonValue


def canonical_json(value: JsonValue) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_hex(value: JsonValue) -> str:
    return hashlib.sha256(canonical_json(value).encode()).hexdigest()
