"""A workflow as a LangGraph graph (ADR-0005, ADR-0022).

LangGraph only does orchestration here: fan-out to parallel branches, joins,
declarative branch conditions and loops. It has no checkpointer and no retry
policy. Nodes that need a model, a child run or a human call back into our
code through ``NodeActions`` (the harness, the Delegator, the ApprovalService),
which memoise their results in our own checkpoint. So every pass replays the
graph from the start: completed work is read back, not redone, and the pass
stops where something is still pending. Our DurableExecutor stays the only
owner of leases, retries and resumption.
"""

import operator
from collections.abc import Callable, Coroutine, Mapping, Sequence
from enum import StrEnum
from typing import Annotated, Any, NamedTuple, Protocol, TypedDict

from langgraph.graph import END, START, StateGraph
from langgraph.graph.state import CompiledStateGraph
from pydantic import JsonValue

from securado.orchestrator.conditions import evaluate
from securado.orchestrator.functions import StepFunction
from securado.orchestrator.workflow import MAX_VISITS, Node, NodeKind, Outcome, Workflow

NAME_PREFIX = "n_"
VISITS_KEY = "visits"
APPROVED = "approved"


class Status(StrEnum):
    OK = "ok"
    WAIT = "wait"
    """Pending child run or approval: this branch stops for this pass."""
    HOLD = "hold"
    """A join whose other branches have not arrived yet."""
    HALT = "halt"
    """A hard stop (limits, loop bound): the workflow escalates."""


class Step(NamedTuple):
    status: Status
    output: JsonValue = None
    reason: str | None = None


class NodeActions(Protocol):
    """What graph nodes call back into. Implementations memoise per node and visit."""

    async def agent(self, node: Node, visit: int, view: Mapping[str, JsonValue]) -> Step: ...

    async def llm(self, node: Node, visit: int, view: Mapping[str, JsonValue]) -> Step: ...

    async def approval(self, node: Node, visit: int, view: Mapping[str, JsonValue]) -> Step: ...


def _merge(left: dict[str, Any], right: dict[str, Any]) -> dict[str, Any]:
    return {**left, **right}


class GraphState(TypedDict):
    data: Annotated[dict[str, Any], _merge]
    visits: Annotated[dict[str, int], _merge]
    status: Annotated[dict[str, str], _merge]
    path: Annotated[list[str], operator.add]
    halts: Annotated[list[str], operator.add]
    outcomes: Annotated[list[str], operator.add]


class _NodeFn(Protocol):
    def __call__(self, state: GraphState) -> Coroutine[Any, Any, dict[str, Any]]: ...


class PassResult(NamedTuple):
    data: dict[str, JsonValue]
    path: tuple[str, ...]
    halts: tuple[str, ...]
    outcomes: tuple[Outcome, ...]


def graph_name(node_id: str) -> str:
    """Prefixed so a node id can never clash with a LangGraph state key."""
    return NAME_PREFIX + node_id


def view_of(state: Mapping[str, Any]) -> dict[str, JsonValue]:
    """What conditions and input paths see: node outputs plus visit counts."""
    return {**state["data"], VISITS_KEY: dict(state["visits"])}


def _run_node(node: Node, functions: Mapping[str, StepFunction], actions: NodeActions) -> "_NodeFn":
    async def run(state: GraphState) -> dict[str, Any]:
        if node.kind is NodeKind.JOIN and not all(a in state["path"] for a in node.after):
            return {"status": {node.id: Status.HOLD}}
        visit = state["visits"].get(node.id, 0) + 1
        if visit > node.max_visits:
            reason = f"{node.id} would run more than {node.max_visits} times"
            return {"status": {node.id: Status.HALT}, "halts": [reason]}
        step = await _execute(node, visit, view_of(state), functions, actions)
        update: dict[str, Any] = {"status": {node.id: step.status}}
        if step.status is Status.HALT:
            update["halts"] = [step.reason or f"{node.id} stopped the workflow"]
        if step.status is not Status.OK:
            return update
        update |= {"visits": {node.id: visit}, "path": [node.id]}
        if step.output is not None:
            update["data"] = {node.id: step.output}
        if node.kind is NodeKind.END and node.outcome is not None:
            update["outcomes"] = [node.outcome.value]
        return update

    return run


async def _execute(
    node: Node,
    visit: int,
    view: Mapping[str, JsonValue],
    functions: Mapping[str, StepFunction],
    actions: NodeActions,
) -> Step:
    match node.kind:
        case NodeKind.STEP:
            return Step(Status.OK, functions[str(node.function)](view))
        case NodeKind.AGENT:
            return await actions.agent(node, visit, view)
        case NodeKind.LLM:
            return await actions.llm(node, visit, view)
        case NodeKind.APPROVAL:
            step = await actions.approval(node, visit, view)
            refused = isinstance(step.output, dict) and step.output.get("status") != APPROVED
            if step.status is Status.OK and refused and node.rejected is None:
                return Step(Status.HALT, step.output, f"{node.id}: approval not given")
            return step
        case _:
            return Step(Status.OK)


def _route(node: Node) -> Callable[[GraphState], Sequence[str] | str]:
    def route(state: GraphState) -> Sequence[str] | str:
        if state["status"].get(node.id) != Status.OK or node.kind is NodeKind.END:
            return END
        if node.kind is NodeKind.BRANCH:
            view = view_of(state)
            chosen = next((c.goto for c in node.cases if evaluate(c.when, view)), node.default)
            return graph_name(str(chosen))
        if node.kind is NodeKind.APPROVAL:
            decision = state["data"].get(node.id)
            approved = isinstance(decision, dict) and decision.get("status") == APPROVED
            if not approved and node.rejected is not None:
                return graph_name(node.rejected)
        return [graph_name(n) for n in node.next]

    return route


def recursion_limit(workflow: Workflow) -> int:
    """Supersteps one pass may take: every node at its loop bound, plus slack."""
    return len(workflow.nodes) * MAX_VISITS + 10


def build_graph(
    workflow: Workflow, functions: Mapping[str, StepFunction], actions: NodeActions
) -> CompiledStateGraph[GraphState, None, GraphState, GraphState]:
    builder: StateGraph[GraphState, None, GraphState, GraphState] = StateGraph(GraphState)
    for node in workflow.nodes:
        builder.add_node(graph_name(node.id), _run_node(node, functions, actions))
        builder.add_conditional_edges(graph_name(node.id), _route(node))
    builder.add_edge(START, graph_name(workflow.start))
    return builder.compile()


async def run_pass(
    workflow: Workflow,
    functions: Mapping[str, StepFunction],
    actions: NodeActions,
    initial: Mapping[str, JsonValue],
) -> PassResult:
    """Replay the workflow from its start until it ends or everything left is pending."""
    graph = build_graph(workflow, functions, actions)
    start: GraphState = {
        "data": dict(initial),
        "visits": {},
        "status": {},
        "path": [],
        "halts": [],
        "outcomes": [],
    }
    final = await graph.ainvoke(start, {"recursion_limit": recursion_limit(workflow)})
    return PassResult(
        data=dict(final["data"]),
        path=tuple(final["path"]),
        halts=tuple(final["halts"]),
        outcomes=tuple(Outcome(o) for o in final["outcomes"]),
    )
