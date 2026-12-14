"""Workflow definitions from configs/workflows/*.yaml (spec section 7).

A workflow is a graph of nodes: ``step`` (a named deterministic function),
``llm`` (one model call, no tools), ``agent`` (a bounded task delegated to a
role), ``approval`` (a human decision), ``branch`` (declarative conditions),
``join`` (wait for parallel branches) and ``end`` (verdict, escalate or
closed). Files are reviewed like code; load-time checks refuse dangling
references, unreachable nodes, unbounded loops and unknown roles, so a bad
workflow breaks startup, not an investigation.
"""

import re
from collections.abc import Collection, Iterable, Mapping
from decimal import Decimal
from enum import StrEnum
from pathlib import Path
from typing import Any, Self

import yaml
from pydantic import Field, JsonValue, field_validator, model_validator

from securado.common.errors import ConfigurationError, NotFoundError
from securado.contracts.base import Contract
from securado.contracts.incident import Incident
from securado.contracts.task import Budget, Role
from securado.gateways.llm.client import ModelTier
from securado.harness.context import RoleProfile
from securado.orchestrator.conditions import PATH_PATTERN, Condition

NODE_ID_PATTERN = r"^[a-z][a-z0-9_]{0,62}$"
MAX_VISITS = 5
RESERVED_IDS = frozenset({"incident", "case", "hypotheses", "visits"})
"""State keys the orchestrator sets itself; a node id cannot shadow them."""


class NodeKind(StrEnum):
    STEP = "step"
    LLM = "llm"
    AGENT = "agent"
    APPROVAL = "approval"
    BRANCH = "branch"
    JOIN = "join"
    END = "end"


class Outcome(StrEnum):
    VERDICT = "verdict"
    ESCALATE = "escalate"
    CLOSED = "closed"


class Case(Contract):
    when: Condition
    goto: str = Field(pattern=NODE_ID_PATTERN)


_REQUIRED: dict[NodeKind, tuple[str, ...]] = {
    NodeKind.STEP: ("function",),
    NodeKind.LLM: ("prompt", "output_schema"),
    NodeKind.AGENT: ("role", "objective"),
    NodeKind.APPROVAL: ("summary", "group"),
    NodeKind.BRANCH: ("default",),
    NodeKind.JOIN: ("after",),
    NodeKind.END: ("outcome",),
}


class Node(Contract):
    id: str = Field(pattern=NODE_ID_PATTERN)
    kind: NodeKind
    next: tuple[str, ...] = ()
    """Successors; more than one fans out in parallel (close with a join)."""
    max_visits: int = Field(default=1, ge=1, le=MAX_VISITS)
    function: str | None = None
    role: Role | None = None
    objective: str | None = Field(default=None, max_length=4000)
    inputs: dict[str, str] = Field(default_factory=dict)
    """Child input name -> dotted path into the workflow state."""
    budget: Budget | None = None
    prompt: str | None = Field(default=None, max_length=8000)
    tier: ModelTier = ModelTier.STANDARD
    output_schema: dict[str, JsonValue] | None = None
    summary: str | None = Field(default=None, max_length=2000)
    group: str | None = Field(default=None, pattern=r"^[a-z0-9][a-z0-9_-]{0,62}$")
    required: int = Field(default=1, ge=1, le=3)
    rejected: str | None = Field(default=None, pattern=NODE_ID_PATTERN)
    """Approval nodes: where to go when refused or expired."""
    cases: tuple[Case, ...] = ()
    default: str | None = Field(default=None, pattern=NODE_ID_PATTERN)
    after: tuple[str, ...] = ()
    outcome: Outcome | None = None

    @field_validator("next", "after", mode="before")
    @classmethod
    def _listify(cls, value: Any) -> Any:  # noqa: ANN401 - raw YAML
        return (value,) if isinstance(value, str) else value

    @field_validator("inputs")
    @classmethod
    def _paths(cls, value: dict[str, str]) -> dict[str, str]:
        bad = [p for p in value.values() if not re.match(PATH_PATTERN, p)]
        if bad:
            raise ValueError(f"bad input paths: {bad}")
        return value

    @model_validator(mode="after")
    def _shape(self) -> Self:
        missing = [f for f in _REQUIRED[self.kind] if getattr(self, f) in (None, (), {})]
        if missing:
            raise ValueError(f"{self.kind} node {self.id} needs: {', '.join(missing)}")
        routes_itself = self.kind in {NodeKind.BRANCH, NodeKind.END}
        if routes_itself and self.next:
            raise ValueError(f"{self.kind} node {self.id} cannot have next")
        if not routes_itself and not self.next:
            raise ValueError(f"{self.kind} node {self.id} needs next")
        return self

    def targets(self) -> tuple[str, ...]:
        extra = (c.goto for c in self.cases)
        tail = (t for t in (self.default, self.rejected) if t is not None)
        return (*self.next, *extra, *tail)


class WorkflowMatch(Contract):
    sources: frozenset[str] = frozenset()
    default: bool = False


class Workflow(Contract):
    name: str = Field(pattern=NODE_ID_PATTERN)
    version: str = Field(pattern=r"^\d+\.\d+\.\d+$")
    description: str = Field(min_length=1, max_length=2000)
    match: WorkflowMatch = Field(default_factory=WorkflowMatch)
    start: str = Field(pattern=NODE_ID_PATTERN)
    nodes: tuple[Node, ...] = Field(min_length=2)
    max_delegations: int = Field(default=10, ge=1, le=50)
    max_cost_usd: Decimal = Field(default=Decimal("5.00"), gt=0, le=Decimal(100))

    @model_validator(mode="after")
    def _graph(self) -> Self:
        problems = graph_problems(self)
        if problems:
            raise ValueError(f"workflow {self.name}: " + "; ".join(problems))
        return self

    def node(self, node_id: str) -> Node:
        return next(n for n in self.nodes if n.id == node_id)


def _reachable(start: str, edges: Mapping[str, Iterable[str]]) -> set[str]:
    seen, todo = {start}, [start]
    while todo:
        for target in edges.get(todo.pop(), ()):
            if target not in seen:
                seen.add(target)
                todo.append(target)
    return seen


def graph_problems(workflow: Workflow) -> list[str]:
    ids = [n.id for n in workflow.nodes]
    if len(set(ids)) != len(ids):
        return ["duplicate node ids"]
    if RESERVED_IDS & set(ids):
        return [f"reserved node ids: {', '.join(sorted(RESERVED_IDS & set(ids)))}"]
    edges = {n.id: n.targets() for n in workflow.nodes}
    problems = [
        f"{n.id} -> unknown {t}"
        for n in workflow.nodes
        for t in (*n.targets(), *n.after)
        if t not in edges
    ]
    if workflow.start not in edges or problems:
        return problems or [f"unknown start {workflow.start}"]
    unreachable = set(ids) - _reachable(workflow.start, edges)
    if unreachable:
        problems.append(f"unreachable: {', '.join(sorted(unreachable))}")
    for join in (n for n in workflow.nodes if n.kind is NodeKind.JOIN):
        problems += [
            f"{a} does not lead to join {join.id}" for a in join.after if join.id not in edges[a]
        ]
    for node in workflow.nodes:
        in_cycle = node.id in set().union(*(_reachable(t, edges) for t in edges[node.id]))
        if in_cycle and node.max_visits < 2:  # noqa: PLR2004
            problems.append(f"{node.id} is in a loop but max_visits is 1")
    if not any(n.kind is NodeKind.END for n in workflow.nodes):
        problems.append("no end node")
    return problems


def _over(budget: Budget, ceiling: Budget) -> list[str]:
    limits = ceiling.model_dump()
    return [k for k, v in budget.model_dump().items() if v > limits[k]]


class WorkflowCatalog:
    """Loaded workflows; ``select`` picks one for an incident deterministically."""

    def __init__(self, workflows: Iterable[Workflow]) -> None:
        self._items = {w.name: w for w in sorted(workflows, key=lambda w: w.name)}

    def get(self, name: str) -> Workflow:
        found = self._items.get(name)
        if found is None:
            raise NotFoundError(f"no workflow {name}")
        return found

    def names(self) -> tuple[str, ...]:
        return tuple(self._items)

    def select(self, incident: Incident) -> Workflow:
        for workflow in self._items.values():
            if incident.source in workflow.match.sources:
                return workflow
        for workflow in self._items.values():
            if workflow.match.default:
                return workflow
        raise NotFoundError(f"no workflow for source {incident.source}")


def check_against(
    workflow: Workflow, profiles: Mapping[Role, RoleProfile], functions: Collection[str]
) -> list[str]:
    problems: list[str] = []
    for node in workflow.nodes:
        if node.kind is NodeKind.STEP and node.function not in functions:
            problems.append(f"{node.id}: unknown function {node.function}")
        if node.kind is NodeKind.AGENT and node.role is not None:
            profile = profiles.get(node.role)
            if profile is None:
                problems.append(f"{node.id}: no profile for role {node.role}")
            elif node.budget is not None and _over(node.budget, profile.budget):
                problems.append(f"{node.id}: budget above the {node.role} profile")
    return problems


def load_workflows(
    directory: Path, profiles: Mapping[Role, RoleProfile], functions: Collection[str]
) -> WorkflowCatalog:
    workflows: list[Workflow] = []
    for path in sorted(directory.glob("*.yaml")):
        try:
            workflow = Workflow.model_validate(yaml.safe_load(path.read_text(encoding="utf-8")))
        except (OSError, yaml.YAMLError, ValueError) as exc:
            raise ConfigurationError(f"invalid workflow {path.name}: {exc}") from exc
        problems = check_against(workflow, profiles, functions)
        if problems:
            raise ConfigurationError(f"invalid workflow {path.name}: {'; '.join(problems)}")
        workflows.append(workflow)
    names = [w.name for w in workflows]
    if len(set(names)) != len(names) or sum(w.match.default for w in workflows) > 1:
        raise ConfigurationError("duplicate workflow names or more than one default")
    return WorkflowCatalog(workflows)
