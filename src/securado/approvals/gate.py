"""ApprovalGate: the Tool Gateway's own approval check (ADR-0014).

Independent of the harness: a high_write or destructive call runs only with
an approval id that is APPROVED, belongs to the same tenant and run, and
whose action matches the call's tool and argument hash. The harness check
and this one must both pass, so no path (loop, direct call, MCP) can run a
risky tool without a human decision.
"""

from dataclasses import dataclass

from securado.approvals.interface import ActionStore, ApprovalStore
from securado.common.clock import Clock
from securado.common.errors import NotFoundError
from securado.common.tenancy import TenantContext
from securado.contracts.action import NEEDS_HUMAN, Stamp
from securado.contracts.approval import ApprovalStatus
from securado.contracts.tool_call import ToolCall, ToolOutcome

APPROVAL_REQUIRED = "tool.approval_required"
APPROVAL_INVALID = "tool.approval_invalid"


@dataclass(frozen=True)
class ApprovalGate:
    approvals: ApprovalStore
    actions: ActionStore
    clock: Clock

    def check(self, ctx: TenantContext, call: ToolCall) -> str | None:
        """None when the call may run, else a denial code."""
        if call.approval_id is None:
            return APPROVAL_REQUIRED if call.risk_class in NEEDS_HUMAN else None
        try:
            request = self.approvals.get(ctx, call.approval_id)
            action = self.actions.get(ctx, request.action_id)
        except NotFoundError:
            return APPROVAL_INVALID
        approved = request.status(self.clock.now()) is ApprovalStatus.APPROVED
        same_run = request.run_id == call.run_id == action.run_id
        same_call = (action.tool_name, action.args_hash) == (call.tool_name, call.args_hash)
        return None if approved and same_run and same_call else APPROVAL_INVALID

    def executed(self, ctx: TenantContext, call: ToolCall, outcome: ToolOutcome) -> None:
        """Stamp the action as executed, once."""
        if call.approval_id is None:
            return
        action = self.actions.get(ctx, self.approvals.get(ctx, call.approval_id).action_id)
        if action.executed is not None:
            return
        stamp = Stamp(actor_id=ctx.actor_id, actor_kind=ctx.actor_kind, at=self.clock.now())
        self.actions.update(ctx, action.evolve(executed=stamp, execution_outcome=outcome))
