"""An in-memory fake of the RP360 standalone API, for tests and local runs.

It follows the documented contract (SOC-AGENT-ENDPOINTS.md, response-shapes.md):
the incident state machine, ``expected_version`` and ``Idempotency-Key`` on
every command, the ``{"detail": {"code", "message"}}`` error shape, and the
verdict body rules. It is plugged in as an httpx2 transport, so the real
Rp360Http and Rp360Client code runs against it unchanged.

It is a fake, not RP360: only the routes the agent layer uses exist, and
response bodies carry the documented fields with plausible values.
"""

import json
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from functools import partial
from typing import Any

import httpx2

PREFIX = "/rp360/api/v1"
BASE_URL = f"http://rp360.test{PREFIX}"

VERDICT_CODES = frozenset(
    {
        "true_positive",
        "false_positive",
        "approved_change",
        "verified_no_longer_occurring",
        "duplicate",
        "other",
    }
)
OPEN_STATES = frozenset(
    {"unowned", "claimed_by_watcher", "assigned", "accepted", "in_progress", "on_hold"}
)
WORKED_STATES = frozenset({"assigned", "accepted", "in_progress", "on_hold"})
AGENT_USER = "standalone"
MIN_REASON = 10
MAX_NOTE = 4000

_FRESHNESS = {
    "state": "fresh",
    "lag_seconds": None,
    "last_success_at": None,
    "watermark": None,
    "last_error": None,
    "lag_e2e_p50_s": None,
    "lag_e2e_p95_s": None,
    "fields_source": "fake",
}


class Refused(Exception):  # noqa: N818 (an HTTP answer, not a bug)
    def __init__(self, status: int, code: str, message: str, **extra: Any) -> None:  # noqa: ANN401
        super().__init__(message)
        self.status = status
        self.body = {"detail": {"code": code, "message": message, **extra}}


@dataclass
class FakeIncident:
    id: str
    title: str
    severity: str = "Medium"
    state: str = "unowned"
    version: int = 1
    episode: int = 1
    assignee: str | None = None
    rule_name: str = "Suspicious sign-in"
    description: str = "Sign-in from an unusual location."
    category: str = "identity"
    source_system: str = "xsoar"
    source_close_code: str | None = None
    source_close_attribution: str | None = None
    observables: list[dict[str, Any]] = field(default_factory=list)
    events: list[dict[str, Any]] = field(default_factory=list)
    verdicts: list[dict[str, Any]] = field(default_factory=list)
    escalations: list[dict[str, Any]] = field(default_factory=list)
    messages: list[dict[str, Any]] = field(default_factory=list)
    response_actions: list[dict[str, Any]] = field(default_factory=list)
    observable_verdicts: list[dict[str, Any]] = field(default_factory=list)
    triaged: bool = False


@dataclass
class FakeReport:
    id: str
    incident_id: str
    state: str = "draft"
    version: int = 1
    visibility: str = "internal"
    sections: dict[str, Any] = field(default_factory=dict)


@dataclass
class FakeRp360:
    """State plus an httpx2 handler. Use ``transport()`` with an AsyncClient."""

    commands_enabled: bool = True
    reports_enabled: bool = True
    incidents: dict[str, FakeIncident] = field(default_factory=dict)
    reports: dict[str, FakeReport] = field(default_factory=dict)
    calls: list[tuple[str, str]] = field(default_factory=list)
    idempotency: dict[str, tuple[str, int, Any]] = field(default_factory=dict)
    fail_next: list[int] = field(default_factory=list)
    """HTTP statuses to answer the next requests with (outage drills)."""
    _seq: int = 0

    def add(self, incident: FakeIncident) -> FakeIncident:
        self.incidents[incident.id] = incident
        return incident

    def transport(self) -> httpx2.MockTransport:
        return httpx2.MockTransport(self.handle)

    # --- dispatch -------------------------------------------------------------

    def handle(self, request: httpx2.Request) -> httpx2.Response:
        path = request.url.path
        self.calls.append((request.method, path))
        if self.fail_next:
            status = self.fail_next.pop(0)
            return httpx2.Response(status, json={"detail": {"code": "fake", "message": "drill"}})
        if not path.startswith(PREFIX):
            return _json(404, {"detail": {"code": "not_found", "message": "no route"}})
        route = path[len(PREFIX) :]
        params = {k: request.url.params.get(k) for k in request.url.params}
        body = json.loads(request.content) if request.content else {}
        try:
            if request.method == "GET":
                return _json(200, self._get(route, params))
            return self._write(request, route, body, params)
        except Refused as exc:
            return _json(exc.status, exc.body)

    def _get(self, route: str, params: dict[str, Any]) -> Any:  # noqa: ANN401, PLR0911, PLR0912
        if route == "/soc/incidents":
            return self._queue(params)
        if route == "/soc/reference":
            return {
                "verdict_codes": [
                    {"code": c, "attributions": [], "labels": []} for c in sorted(VERDICT_CODES)
                ],
                "severities": ["Critical", "High", "Medium", "Low", "Informational"],
                "hold_reasons": [
                    "waiting_client",
                    "waiting_source",
                    "waiting_ti",
                    "waiting_ir",
                    "other",
                ],
                "freshness": _FRESHNESS,
            }
        if route == "/soc/report-templates":
            return {
                "templates": [
                    {
                        "id": "incident_standard",
                        "version": "1",
                        "sections": [
                            {"id": "summary", "title": "Summary", "autofill": [], "fields": []},
                            {"id": "analysis", "title": "Analysis", "autofill": [], "fields": []},
                            {
                                "id": "recommendations",
                                "title": "Recommendations",
                                "autofill": [],
                                "fields": [],
                            },
                        ],
                    }
                ]
            }
        if route == "/entities":
            return self._entities(params)
        if route == "/search":
            return {"items": [], "total": 0, "query": {"text": params.get("q", "")}}
        if route == "/v3/investigate/pivot":
            return {"kind": params.get("kind"), "items": [], "total": 0}
        if m := re.fullmatch(r"/v3/entities/([a-z_]+)/([^/]+)/context", route):
            return {
                "headline_facts": [{"label": "Type", "value": m.group(1)}],
                "posture": {
                    "open_incidents": 1,
                    "critical_vulns": 0,
                    "kev_vulns": 0,
                    "exposures": 0,
                    "last_seen": "2026-12-14T09:00:00Z",
                },
                "owner": None,
                "os": None,
                "criticality": "high",
                "partial": False,
            }
        if m := re.fullmatch(r"/soc/reports/([^/]+)", route):
            return self._report_view(self._report(m.group(1)))
        if m := re.fullmatch(r"/soc/incidents/([^/]+)", route):
            return self._view(self._incident(m.group(1)))
        if m := re.fullmatch(r"/soc/incidents/([^/]+)/(\w[\w-]*)", route):
            return self._incident_part(self._incident(m.group(1)), m.group(2))
        if m := re.fullmatch(r"/v3/incidents/([^/]+)/(\w+)", route):
            return self._v3_part(self._incident(m.group(1)), m.group(2))
        if m := re.fullmatch(r"/v3/investigate/([^/]+)/summary", route):
            inc = self._incident(m.group(1))
            return {
                "incident": {
                    "id": inc.id,
                    "title": inc.title,
                    "state": inc.state,
                    "tenant": "securado",
                    "owner": inc.assignee,
                },
                "brief": self._brief(inc),
                "scope": {"in_scope": [], "confirmed": [], "cleared": []},
                "evidence": [],
                "timeline": self._timeline(inc)["items"],
                "timeline_partial": False,
                "notes": [e for e in inc.events if e["type"] == "note"],
                "tasks": [],
                "links": [],
                "outcome": None,
            }
        if m := re.fullmatch(r"/v4/incidents/([^/]+)/report", route):
            inc = self._incident(m.group(1))
            return {
                "header": {
                    "title": inc.title,
                    "severity": inc.severity,
                    "state": inc.state,
                    "verdict": inc.verdicts[-1]["code"] if inc.verdicts else None,
                },
                "missing": [] if inc.verdicts else ["verdict"],
            }
        raise Refused(404, "not_found", f"no route {route}")

    def _write(  # noqa: PLR0911
        self, request: httpx2.Request, route: str, body: dict[str, Any], params: dict[str, Any]
    ) -> httpx2.Response:
        key = request.headers.get("Idempotency-Key")
        if request.method == "PUT" and route == "/v3/observables/verdict":
            inc = self._incident(str(params.get("incident")))
            if body.get("verdict") not in {"benign", "suspicious", "malicious"}:
                raise Refused(422, "invalid_verdict", "verdict must be benign|suspicious|malicious")
            inc.observable_verdicts.append(dict(body))
            return _json(200, {"ok": True, **body})
        if m := re.fullmatch(r"/soc/incidents/([^/]+)/reports", route):
            return self._idempotent(key, body, partial(self._create_report, m.group(1), body))
        if m := re.fullmatch(r"/soc/reports/([^/]+)/(autofill|validate)", route):
            return _json(200, self._report_step(m.group(1), m.group(2), body))
        if m := re.fullmatch(r"/soc/reports/([^/]+)/(draft|submit)", route):
            step = partial(self._report_step, m.group(1), m.group(2), body)
            return self._idempotent(key, body, step)
        if m := re.fullmatch(r"/soc/incidents/([^/]+)/client/messages", route):
            return self._idempotent(key, body, partial(self._message, m.group(1), body))
        if m := re.fullmatch(r"/soc/incidents/([^/]+)/(escalations|response-actions)", route):
            record = partial(self._side_record, m.group(1), m.group(2), body)
            return self._idempotent(key, body, record)
        if m := re.fullmatch(r"/soc/incidents/([^/]+)/([\w-]+)", route):
            return self._command(key, m.group(1), m.group(2), body)
        raise Refused(404, "not_found", f"no route {route}")

    # --- commands -------------------------------------------------------------

    def _idempotent(
        self, key: str | None, body: dict[str, Any], run: Callable[[], Any]
    ) -> httpx2.Response:
        if not key:
            raise Refused(422, "idempotency_key_required", "Idempotency-Key header is required")
        fingerprint = json.dumps(body, sort_keys=True)
        if key in self.idempotency:
            seen_fp, status, answer = self.idempotency[key]
            if seen_fp != fingerprint:
                raise Refused(409, "idempotency_conflict", "key reused with a different body")
            return _json(status, {**answer, "replayed": True})
        answer = run()
        self.idempotency[key] = (fingerprint, 200, answer)
        return _json(200, {**answer, "replayed": False})

    def _command(
        self, key: str | None, iid: str, action: str, body: dict[str, Any]
    ) -> httpx2.Response:
        if not key:
            raise Refused(422, "idempotency_key_required", "Idempotency-Key header is required")
        fingerprint = json.dumps(body, sort_keys=True)
        if key in self.idempotency:
            seen_fp, status, answer = self.idempotency[key]
            if seen_fp != fingerprint:
                raise Refused(409, "idempotency_conflict", "key reused with a different body")
            return _json(status, {**answer, "replayed": True})
        if not self.commands_enabled:
            raise Refused(403, "commands_disabled", "incident commands are disabled")
        inc = self._incident(iid)
        if "expected_version" not in body:
            raise Refused(422, "expected_version_required", "expected_version is required")
        if int(body["expected_version"]) != inc.version:
            raise Refused(409, "version_conflict", "stale version", latest=self._view(inc))
        handler = {
            "claim": self._claim,
            "start": self._start,
            "note": self._note,
            "severity": self._severity,
            "triage-complete": self._triage,
            "verdict": self._verdict,
            "hold": self._hold,
            "release-hold": self._release_hold,
        }.get(action)
        if handler is None:
            raise Refused(404, "not_found", f"no command {action}")
        event = handler(inc, body)
        inc.version += 1
        event["version_after"] = inc.version
        inc.events.append(event)
        answer = {"incident": self._view(inc), "event": event, "events": [event]}
        if action == "verdict":
            answer["verdict"] = inc.verdicts[-1]
        self.idempotency[key] = (fingerprint, 200, answer)
        return _json(200, {**answer, "replayed": False})

    def _event(
        self,
        inc: FakeIncident,
        event_type: str,
        to_state: str,
        **payload: Any,  # noqa: ANN401
    ) -> dict[str, Any]:
        self._seq += 1
        return {
            "seq": self._seq,
            "episode": inc.episode,
            "type": event_type,
            "actor_kind": "user",
            "actor_id": AGENT_USER,
            "actor_name": AGENT_USER,
            "role": None,
            "from_state": inc.state,
            "to_state": to_state,
            "reason": payload.get("reason"),
            "payload": payload,
            "effective_at": "2026-12-14T10:00:00Z",
            "recorded_at": "2026-12-14T10:00:00Z",
        }

    def _transition(
        self,
        inc: FakeIncident,
        allowed_from: set[str],
        to: str,
        event_kind: str,
        **p: Any,  # noqa: ANN401
    ) -> dict[str, Any]:
        if inc.state not in allowed_from:
            raise Refused(
                409,
                "illegal_transition",
                f"{event_kind} not allowed from {inc.state}",
                allowed=sorted(self._allowed(inc)),
            )
        event = self._event(inc, event_kind, to, **p)
        inc.state = to
        return event

    def _require_assignee(self, inc: FakeIncident) -> None:
        if inc.assignee != AGENT_USER:
            raise Refused(403, "not_assignee", "caller is not the assignee")

    def _claim(self, inc: FakeIncident, body: dict[str, Any]) -> dict[str, Any]:
        kind = body.get("kind", "self")
        to = "accepted" if kind == "self" else "claimed_by_watcher"
        event = self._transition(inc, {"unowned"}, to, "claimed", kind=kind)
        inc.assignee = AGENT_USER
        return event

    def _start(self, inc: FakeIncident, _body: dict[str, Any]) -> dict[str, Any]:
        if inc.state == "accepted":
            self._require_assignee(inc)
        return self._transition(inc, {"accepted"}, "in_progress", "started")

    def _note(self, inc: FakeIncident, body: dict[str, Any]) -> dict[str, Any]:
        text = str(body.get("text", ""))
        if inc.state not in OPEN_STATES:
            raise Refused(409, "illegal_transition", "notes need an open incident", allowed=[])
        if not 1 <= len(text) <= MAX_NOTE:
            raise Refused(422, "text_length", "text must be 1 to 4000 characters")
        return self._event(inc, "note", inc.state, text=text)

    def _severity(self, inc: FakeIncident, body: dict[str, Any]) -> dict[str, Any]:
        if len(str(body.get("reason", ""))) < MIN_REASON:
            raise Refused(422, "reason_required", "reason of at least 10 characters")
        inc.severity = str(body["severity"])
        return self._event(inc, "severity_changed", inc.state, severity=inc.severity)

    def _triage(self, inc: FakeIncident, body: dict[str, Any]) -> dict[str, Any]:
        self._require_assignee(inc)
        if inc.state != "in_progress":
            raise Refused(
                409,
                "illegal_transition",
                "triage needs in_progress",
                allowed=sorted(self._allowed(inc)),
            )
        if not body.get("decision") or "severity_confirmed" not in body:
            raise Refused(422, "decision_required", "decision and severity_confirmed are required")
        inc.triaged = True
        return self._event(inc, "triage_completed", inc.state, decision=body["decision"])

    def _verdict(self, inc: FakeIncident, body: dict[str, Any]) -> dict[str, Any]:
        self._require_assignee(inc)
        if inc.state != "in_progress":
            raise Refused(
                409,
                "illegal_transition",
                "verdict needs in_progress",
                allowed=sorted(self._allowed(inc)),
            )
        if not inc.triaged:
            raise Refused(422, "triage_required", "call triage-complete first")
        code = body.get("code")
        if code not in VERDICT_CODES:
            raise Refused(422, "invalid_code", "unknown verdict code")
        if len(str(body.get("reason", ""))) < MIN_REASON:
            raise Refused(422, "reason_required", "reason of at least 10 characters")
        attribution = body.get("attribution")
        if code in {"true_positive", "false_positive"} and attribution not in {"client", "soc"}:
            raise Refused(422, "attribution_required", "attribution client|soc required")
        if code not in {"true_positive", "false_positive"} and attribution not in {None, "none"}:
            raise Refused(422, "attribution_required", "attribution must be omitted")
        if code == "false_positive" and not isinstance(body.get("systemic_fp"), bool):
            raise Refused(422, "systemic_required", "systemic_fp is required for false_positive")
        remediation = body.get("remediation_state", "not_required")
        open_work = any(e["state"] == "open" for e in inc.escalations) or any(
            a["state"] not in {"closed", "cancelled"} for a in inc.response_actions
        )
        if code == "true_positive" and open_work and remediation != "pending_external":
            raise Refused(422, "open_response_requires_pending_external", "use pending_external")
        if code != "true_positive" and remediation != "not_required":
            raise Refused(422, "remediation_gate", "only not_required for this code")
        result = "source_open"
        if inc.source_close_code:
            result = "match" if inc.source_close_code == code else "mismatch"
        verdict = {
            "id": f"vd-{len(inc.verdicts) + 1}",
            "code": code,
            "attribution": attribution,
            "reason": body["reason"],
            "remediation_state": remediation,
            "comparison": {"result": result, "source_code": inc.source_close_code},
        }
        inc.verdicts.append(verdict)
        return self._transition(inc, {"in_progress"}, "resolved", "verdict_signed", code=code)

    def _hold(self, inc: FakeIncident, body: dict[str, Any]) -> dict[str, Any]:
        return self._transition(
            inc, {"in_progress"}, "on_hold", "held", hold_reason=body.get("hold_reason")
        )

    def _release_hold(self, inc: FakeIncident, _body: dict[str, Any]) -> dict[str, Any]:
        return self._transition(inc, {"on_hold"}, "in_progress", "hold_released")

    def _side_record(self, iid: str, kind: str, body: dict[str, Any]) -> dict[str, Any]:
        """Escalations and response actions: Idempotency-Key, no expected_version."""
        inc = self._incident(iid)
        if kind == "escalations":
            event = self._escalate(inc, body)
            result: dict[str, Any] = {"escalation": inc.escalations[-1]}
        else:
            event = self._response_action(inc, body)
            result = {"action": inc.response_actions[-1]}
        inc.events.append(event)
        return result

    def _escalate(self, inc: FakeIncident, body: dict[str, Any]) -> dict[str, Any]:
        if inc.state not in WORKED_STATES:
            raise Refused(
                409, "illegal_transition", "escalation needs a worked incident", allowed=[]
            )
        if any(e["state"] == "open" for e in inc.escalations):
            raise Refused(409, "escalation_open", "one open escalation per incident")
        if not body.get("reason"):
            raise Refused(422, "reason_required", "reason is required")
        inc.escalations.append(
            {"id": f"esc-{len(inc.escalations) + 1}", "state": "open", "reason": body["reason"]}
        )
        return self._event(inc, "escalated", inc.state, reason=body["reason"])

    def _response_action(self, inc: FakeIncident, body: dict[str, Any]) -> dict[str, Any]:
        if inc.state not in WORKED_STATES:
            raise Refused(409, "illegal_transition", "response needs a worked incident", allowed=[])
        if body.get("action_type") not in {
            "block_address",
            "isolate_host",
            "disable_account",
            "manual_other",
        }:
            raise Refused(422, "invalid_action_type", "unknown action_type")
        if len(str(body.get("rationale", ""))) < MIN_REASON:
            raise Refused(422, "rationale_required", "rationale of at least 10 characters")
        action = {"id": f"ra-{len(inc.response_actions) + 1}", "state": "requested", **body}
        inc.response_actions.append(action)
        return self._event(inc, "response_requested", inc.state, action_type=body["action_type"])

    def _message(self, iid: str, body: dict[str, Any]) -> dict[str, Any]:
        inc = self._incident(iid)
        text = str(body.get("body", ""))
        if not 1 <= len(text) <= 8000:  # noqa: PLR2004
            raise Refused(422, "body_length", "body must be 1 to 8000 characters")
        inc.messages.append({"body": text})
        return {"message": {"id": f"msg-{len(inc.messages)}", "body": text}}

    # --- reports ----------------------------------------------------------------

    def _create_report(self, iid: str, body: dict[str, Any]) -> dict[str, Any]:
        if not self.reports_enabled:
            raise Refused(403, "flag_disabled", "soc.reports is off")
        self._incident(iid)
        rid = f"rpt-{len(self.reports) + 1}"
        report = FakeReport(rid, iid, visibility=str(body.get("visibility", "internal")))
        self.reports[rid] = report
        return {"report": self._report_view(report)}

    def _report_step(self, rid: str, step: str, body: dict[str, Any]) -> dict[str, Any]:
        report = self._report(rid)
        if step == "draft":
            if report.state != "draft":
                raise Refused(409, "illegal_transition", "only drafts can be edited", allowed=[])
            report.sections.update(body.get("sections") or {})
            report.version += 1
        elif step == "autofill":
            report.sections.setdefault("summary", self.incidents[report.incident_id].title)
        elif step == "validate":
            missing = [s for s in ("summary", "analysis") if not report.sections.get(s)]
            return {"ok": not missing, "missing": missing, "report": self._report_view(report)}
        elif step == "submit":
            if report.state != "draft":
                raise Refused(409, "illegal_transition", "already submitted", allowed=[])
            report.state = "submitted"
        return {"report": self._report_view(report)}

    def _report_view(self, report: FakeReport) -> dict[str, Any]:
        return {
            "id": report.id,
            "incident_id": report.incident_id,
            "state": report.state,
            "version": report.version,
            "visibility": report.visibility,
            "sections": dict(report.sections),
        }

    def _report(self, rid: str) -> FakeReport:
        report = self.reports.get(rid)
        if report is None:
            raise Refused(404, "not_found", "report not found")
        return report

    # --- views ----------------------------------------------------------------

    def _incident(self, iid: str) -> FakeIncident:
        inc = self.incidents.get(iid)
        if inc is None:
            raise Refused(404, "not_found", "incident not found")
        return inc

    def _allowed(self, inc: FakeIncident) -> set[str]:
        return {
            "unowned": {"claim", "assign", "note", "severity"},
            "accepted": {"start", "release", "note", "severity"},
            "in_progress": {"triage-complete", "verdict", "hold", "note", "severity"},
            "on_hold": {"release-hold", "note", "severity"},
            "resolved": {"reopen", "verdict/correct"},
        }.get(inc.state, {"note"})

    def _view(self, inc: FakeIncident) -> dict[str, Any]:
        close = {
            "raw": inc.source_close_code,
            "code": inc.source_close_code,
            "attribution": inc.source_close_attribution,
            "parse_status": "parsed",
            "parse_label": inc.source_close_code or "",
        }
        return {
            "id": inc.id,
            "version": inc.version,
            "state": inc.state,
            "episode": inc.episode,
            "tenant": "securado",
            "source": {
                "system": inc.source_system,
                "instance": "x_labs",
                "incident_id": f"x-{inc.id}",
                "title": inc.title,
                "severity": {"source": 2, "label": inc.severity, "normalized": inc.severity},
                "owner": None,
                "analyst": "",
                "watcher": "",
                "closed": inc.source_close_code is not None,
                "close": close,
                "synced_at": "2026-12-14T09:00:00Z",
                "rule_name": inc.rule_name,
                "tactics": ["initial_access"],
                "occurred_at": "2026-12-14T08:55:00Z",
            },
            "rp360": {
                "assignee": inc.assignee,
                "watcher": None,
                "severity_effective": inc.severity,
                "tier_required": "L1",
                "exception_class": None,
                "hold_reason": None,
                "resolution_basis": "workflow",
            },
            "verdict": inc.verdicts[-1] if inc.verdicts else None,
            "comparison": inc.verdicts[-1]["comparison"] if inc.verdicts else None,
            "allowed_actions": sorted(self._allowed(inc)),
            "blocked_actions": [],
            "next_step": {"title": "next", "primary": None, "options": [], "blocked": []},
            "freshness": _FRESHNESS,
        }

    def _row(self, inc: FakeIncident) -> dict[str, Any]:
        return {
            "id": inc.id,
            "version": inc.version,
            "state": inc.state,
            "episode": inc.episode,
            "severity": inc.severity,
            "title": inc.title,
            "source_instance": "x_labs",
            "source_incident_id": f"x-{inc.id}",
            "source_closed": inc.source_close_code is not None,
            "tenant": "securado",
            "tenant_name": "Securado",
            "reopened": False,
            "source_created_at": "2026-12-14T08:55:00Z",
            "synced_at": "2026-12-14T09:00:00Z",
        }

    def _queue(self, params: dict[str, Any]) -> dict[str, Any]:
        rows = list(self.incidents.values())
        if params.get("open") == "true":
            rows = [i for i in rows if i.state in OPEN_STATES]
        if params.get("unowned") == "true":
            rows = [i for i in rows if i.state == "unowned"]
        if params.get("state"):
            rows = [i for i in rows if i.state == params["state"]]
        if params.get("severity"):
            rows = [i for i in rows if i.severity == params["severity"]]
        limit = int(params.get("limit") or 50)
        return {
            "items": [self._row(i) for i in rows[:limit]],
            "next_cursor": None,
            "freshness": _FRESHNESS,
        }

    def _incident_part(self, inc: FakeIncident, part: str) -> dict[str, Any]:
        if part == "events":
            return {"items": list(inc.events), "next_after_seq": None, "freshness": _FRESHNESS}
        if part == "verdicts":
            return {"items": list(inc.verdicts), "freshness": _FRESHNESS}
        if part == "escalations":
            return {"escalations": list(inc.escalations)}
        if part == "response-actions":
            return {"actions": list(inc.response_actions)}
        if part == "tuning-evidence":
            return {
                "recurrence": {"7d": 0, "30d": 1},
                "open_request": None,
                "requests": [],
                "rule_candidates": [],
                "indicator_candidates": [],
                "hint": None,
            }
        if part == "reports":
            return {
                "reports": [
                    self._report_view(r) for r in self.reports.values() if r.incident_id == inc.id
                ]
            }
        raise Refused(404, "not_found", f"no part {part}")

    def _brief(self, inc: FakeIncident) -> dict[str, Any]:
        return {
            "source": {
                "system": inc.source_system,
                "brand": "XSOAR",
                "product": "XSOAR",
                "instance": "x_labs",
            },
            "what_happened": {
                "headline": inc.title,
                "description": inc.description,
                "rule": inc.rule_name,
                "category": inc.category,
                "first_seen": "2026-12-14T08:55:00Z",
                "last_seen": "2026-12-14T08:56:00Z",
                "count": 1,
            },
            "affected": [],
            "severity": {"label": inc.severity, "confidence": "medium"},
            "mitre": [{"tactic": "Initial Access", "technique": "Valid Accounts", "id": "T1078"}],
            "recommended": [],
            "closure": {"reason": None, "code": None, "notes": None, "analyst": None, "at": ""},
            "handled_before": [],
            "source_fields": [{"label": "rule", "value": inc.rule_name}],
            "partial": False,
        }

    def _timeline(self, inc: FakeIncident) -> dict[str, Any]:
        return {
            "items": [
                {
                    "at": "2026-12-14T08:55:00Z",
                    "lane": "source",
                    "title": inc.title,
                    "detail": inc.description,
                    "refs": [],
                    "actor": None,
                }
            ],
            "partial": False,
        }

    def _v3_part(self, inc: FakeIncident, part: str) -> dict[str, Any]:
        if part == "brief":
            return self._brief(inc)
        if part == "observables":
            return {"items": list(inc.observables), "partial": False}
        if part == "timeline":
            return self._timeline(inc)
        if part == "related":
            return {"coalesced": [], "correlated": [], "shared_entity": [], "partial": False}
        raise Refused(404, "not_found", f"no part {part}")

    def _entities(self, params: dict[str, Any]) -> dict[str, Any]:
        q = str(params.get("q") or "")
        kind = str(params.get("type") or "device")
        items = (
            [
                {
                    "type": kind,
                    "golden_id": f"g-{kind}-{q}",
                    "label": q,
                    "pipeline_id": "securado",
                    "org": None,
                    "source_system": "sentinelone",
                    "severity_id": None,
                    "event_time": "2026-12-14T08:00:00Z",
                    "last_seen": "2026-12-14T08:00:00Z",
                    "source_count": None,
                }
            ]
            if q
            else []
        )
        return {"items": items, "total": len(items), "next_cursor": None}


def _json(status: int, body: Any) -> httpx2.Response:  # noqa: ANN401
    return httpx2.Response(status, json=body)
