"""RP360 queue rows as alert fields for intake (Phase 7 Batch 5, ADR-0033).

RP360 field names stay here (CLAUDE.md, IDs). The text is untrusted alert
data; the analyst's close code is never copied into it.
"""

from collections.abc import Mapping
from typing import Any

from securado.contracts.incident import Entity, EntityKind
from securado.riskpulse_client.rp360.riskpulse import map_severity

SOURCE = "rp360"
MAX_ENTITIES = 200
MAX_TEXT = 4000

_KINDS: Mapping[str, EntityKind] = {
    "ip": EntityKind.IP,
    "ipv4": EntityKind.IP,
    "ipv6": EntityKind.IP,
    "src_ip": EntityKind.IP,
    "dst_ip": EntityKind.IP,
    "host": EntityKind.HOST,
    "hostname": EntityKind.HOST,
    "device": EntityKind.HOST,
    "user": EntityKind.USER,
    "username": EntityKind.USER,
    "account": EntityKind.USER,
    "domain": EntityKind.DOMAIN,
    "fqdn": EntityKind.DOMAIN,
    "url": EntityKind.URL,
    "email": EntityKind.EMAIL,
    "hash": EntityKind.FILE_HASH,
    "md5": EntityKind.FILE_HASH,
    "sha1": EntityKind.FILE_HASH,
    "sha256": EntityKind.FILE_HASH,
    "file_hash": EntityKind.FILE_HASH,
    "process": EntityKind.PROCESS,
}


def entities(observables: object) -> tuple[Entity, ...]:
    """Observables RP360 lists for the incident, as our entities. Unknown kinds are skipped."""
    items = (observables.get("items") or []) if isinstance(observables, dict) else []
    found: dict[tuple[EntityKind, str], Entity] = {}
    for item in items:
        if not isinstance(item, dict):
            continue
        kind = _KINDS.get(str(item.get("kind", "")).lower())
        value = str(item.get("value") or "").strip()[:2048]
        if kind is not None and value:
            found.setdefault((kind, value), Entity(kind=kind, value=value))
        if len(found) >= MAX_ENTITIES:
            break
    return tuple(found.values())


def assertion(row: Mapping[str, Any], brief: object) -> str:
    what = (brief.get("what_happened") or {}) if isinstance(brief, dict) else {}
    parts = [
        f"RP360 incident {row.get('id')}: {row.get('title') or what.get('headline') or ''}",
        f"Rule: {what.get('rule')}" if what.get("rule") else "",
        f"Category: {what.get('category')}" if what.get("category") else "",
        str(what.get("description") or ""),
    ]
    return "\n".join(p for p in parts if p)[:MAX_TEXT] or f"RP360 incident {row.get('id')}"


def intake_fields(
    row: Mapping[str, Any],
    brief: object,
    observables: object,
    pipeline_id: str,
    source: str = SOURCE,
) -> dict[str, Any]:
    """Fields for an IncidentIntake. One run per incident episode (dedupe key)."""
    incident_id = str(row["id"])
    return {
        "riskpulse_case_id": incident_id,
        "source": source,
        "raw_assertion": assertion(row, brief),
        "severity": map_severity(row.get("severity")),
        "entities": entities(observables),
        "dedupe_key": f"{source}:{pipeline_id}:{incident_id}:ep{int(row.get('episode') or 1)}",
    }
