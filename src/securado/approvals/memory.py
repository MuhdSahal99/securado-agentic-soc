"""In-memory approval and action stores, for tests and local runs."""

import threading
from datetime import datetime

from securado.approvals.interface import apply_decision, check_progression, is_resolved
from securado.common.errors import NotFoundError
from securado.common.tenancy import TenantContext
from securado.contracts.action import ActionRecord
from securado.contracts.approval import ApprovalRequest, ApproverDecision


class InMemoryApprovalStore:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._items: dict[str, ApprovalRequest] = {}
        self._by_action: dict[tuple[str, str], str] = {}
        self._handled: set[str] = set()

    def create(self, ctx: TenantContext, request: ApprovalRequest) -> ApprovalRequest:
        ctx.require_tenant(request.tenant_id)
        with self._lock:
            existing = self._by_action.get((request.tenant_id, request.action_id))
            if existing is not None:
                return self._items[existing]
            self._items[request.id] = request
            self._by_action[(request.tenant_id, request.action_id)] = request.id
            return request

    def get(self, ctx: TenantContext, approval_id: str) -> ApprovalRequest:
        with self._lock:
            return self._get(ctx, approval_id)

    def _get(self, ctx: TenantContext, approval_id: str) -> ApprovalRequest:
        item = self._items.get(approval_id)
        if item is None or item.tenant_id != ctx.tenant_id:
            raise NotFoundError("approval not found", details={"approval_id": approval_id})
        return item

    def decide(
        self, ctx: TenantContext, approval_id: str, decision: ApproverDecision
    ) -> ApprovalRequest:
        with self._lock:
            updated = apply_decision(self._get(ctx, approval_id), decision)
            self._items[approval_id] = updated
            return updated

    def list_open(self, ctx: TenantContext, now: datetime) -> list[ApprovalRequest]:
        with self._lock:
            found = [
                r
                for r in self._items.values()
                if r.tenant_id == ctx.tenant_id and not is_resolved(r, now)
            ]
        return sorted(found, key=lambda r: (r.created_at, r.id))

    def for_run(self, ctx: TenantContext, run_id: str) -> list[ApprovalRequest]:
        with self._lock:
            found = [
                r
                for r in self._items.values()
                if r.tenant_id == ctx.tenant_id and r.run_id == run_id
            ]
        return sorted(found, key=lambda r: (r.created_at, r.id))

    def due(self, now: datetime, limit: int = 100) -> list[ApprovalRequest]:
        with self._lock:
            found = [
                r for r in self._items.values() if r.id not in self._handled and is_resolved(r, now)
            ]
        return sorted(found, key=lambda r: (r.created_at, r.id))[:limit]

    def mark_handled(self, ctx: TenantContext, approval_id: str, at: datetime) -> None:
        with self._lock:
            self._get(ctx, approval_id)
            self._handled.add(approval_id)


class InMemoryActionStore:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._items: dict[str, ActionRecord] = {}
        self._by_key: dict[tuple[str, str], str] = {}

    def record(self, ctx: TenantContext, action: ActionRecord) -> ActionRecord:
        ctx.require_tenant(action.tenant_id)
        with self._lock:
            existing = self._by_key.get((action.tenant_id, action.idempotency_key))
            if existing is not None:
                return self._items[existing]
            self._items[action.id] = action
            self._by_key[(action.tenant_id, action.idempotency_key)] = action.id
            return action

    def get(self, ctx: TenantContext, action_id: str) -> ActionRecord:
        with self._lock:
            return self._get(ctx, action_id)

    def _get(self, ctx: TenantContext, action_id: str) -> ActionRecord:
        item = self._items.get(action_id)
        if item is None or item.tenant_id != ctx.tenant_id:
            raise NotFoundError("action not found", details={"action_id": action_id})
        return item

    def update(self, ctx: TenantContext, action: ActionRecord) -> ActionRecord:
        ctx.require_tenant(action.tenant_id)
        with self._lock:
            check_progression(self._get(ctx, action.id), action)
            self._items[action.id] = action
            return action

    def for_run(self, ctx: TenantContext, run_id: str) -> list[ActionRecord]:
        with self._lock:
            found = [
                a
                for a in self._items.values()
                if a.tenant_id == ctx.tenant_id and a.run_id == run_id
            ]
        return sorted(found, key=lambda a: (a.created_at, a.id))
