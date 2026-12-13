"""Deterministic workflow steps (``kind: step``), named in workflow files.

They read and return workflow state only: no model, no tools, no I/O. A
workflow can name only functions registered here, checked at load time.
"""

from collections.abc import Callable, Mapping

from pydantic import JsonValue

StepFunction = Callable[[Mapping[str, JsonValue]], dict[str, JsonValue]]
MAX_ENTITIES_PER_KIND = 20


def intake(state: Mapping[str, JsonValue]) -> dict[str, JsonValue]:
    """Group the incident's entities by kind, for triage and routing."""
    incident = state.get("incident")
    entities = incident.get("entities") if isinstance(incident, dict) else None
    grouped: dict[str, list[JsonValue]] = {}
    for entity in entities if isinstance(entities, list) else []:
        if isinstance(entity, dict) and isinstance(entity.get("kind"), str):
            values = grouped.setdefault(str(entity["kind"]), [])
            if entity.get("value") not in values and len(values) < MAX_ENTITIES_PER_KIND:
                values.append(entity.get("value"))
    severity = incident.get("severity") if isinstance(incident, dict) else None
    return {"entities": dict(grouped), "severity": severity}


STEP_FUNCTIONS: Mapping[str, StepFunction] = {"intake": intake}
