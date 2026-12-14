"""Completion checks for a final answer (spec section 4, harness/verification.py).

A delegated task must end with a JSON object that matches its role's output
schema, and every evidence id it cites must have been collected in this run.
Citations are any string values under keys ending in ``evidence_ids``. A
claim such as ``note_added: true`` must be backed by a successful call of the
tool the role profile names for it (``claims``), so a failed write cannot be
reported as done (ADR-0026). A
rejected answer is sent back to the model with the reasons; after a few
rejections the run fails and escalates (termination.py).
"""

import json
import re
from collections.abc import Collection, Mapping

from pydantic import JsonValue

from securado.contracts.task import Task
from securado.gateways.tool.registry import schema_errors
from securado.harness import guardrails
from securado.harness.context import RoleProfile

CITATION_SUFFIX = "evidence_ids"
MAX_REPORTED = 5
_FENCE_RE = re.compile(r"^```(?:json)?\s*(.*?)\s*```$", re.S)


def requires_structured_output(profile: RoleProfile, task: Task) -> bool:
    """Delegated tasks (with a parent run) must return the role's JSON output."""
    return profile.output_schema is not None and task.parent_run_id is not None


def _cited(value: JsonValue, key: str = "") -> list[str]:
    if isinstance(value, dict):
        return [c for k, v in value.items() for c in _cited(v, k)]
    if isinstance(value, list):
        return [c for item in value for c in _cited(item, key)]
    if isinstance(value, str) and key.endswith(CITATION_SUFFIX):
        return [value]
    return []


def parse_answer(text: str) -> JsonValue:
    """The answer's JSON, allowing one surrounding code fence. Raises ValueError."""
    body = text.strip()
    match = _FENCE_RE.match(body)
    parsed: JsonValue = json.loads(match.group(1) if match else body)
    return parsed


def verify_output(
    text: str,
    schema: Mapping[str, JsonValue],
    evidence_ids: Collection[str],
    claims: Mapping[str, str] | None = None,
    succeeded: Collection[str] = (),
) -> tuple[JsonValue, list[str]]:
    """Return the parsed output and a list of problems (empty when accepted)."""
    try:
        output = parse_answer(text)
    except ValueError:
        return None, ["the answer is not a JSON object"]
    if not isinstance(output, dict):
        return None, ["the answer is not a JSON object"]
    problems = schema_errors(schema, output) + guardrails.output_problems(output)
    unknown = sorted({c for c in _cited(output) if c not in evidence_ids})
    if unknown:
        shown = ", ".join(unknown[:MAX_REPORTED])
        problems.append(f"cites evidence ids not collected in this run: {shown}")
    for field, tool in (claims or {}).items():
        if output.get(field) and tool not in succeeded:
            problems.append(f"{field} is claimed but {tool} did not succeed in this run")
    return output, problems[:MAX_REPORTED]
