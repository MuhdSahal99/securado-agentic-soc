"""RP360 queue rows to intake fields (Phase 7 Batch 5, ADR-0033)."""

from securado.contracts.incident import EntityKind, Severity
from securado.riskpulse_client.rp360.intake import MAX_ENTITIES, entities, intake_fields

ROW = {"id": "SOC-1", "title": "Port scan", "severity": "High", "episode": 2}
BRIEF = {"what_happened": {"rule": "Scan", "category": "network", "description": "312 hosts"}}


def test_fields_map_severity_source_and_one_run_per_episode():
    fields = intake_fields(ROW, BRIEF, {"items": []}, "p1")
    assert fields["riskpulse_case_id"] == "SOC-1"
    assert fields["source"] == "rp360"
    assert fields["severity"] is Severity.HIGH
    assert fields["dedupe_key"] == "rp360:p1:SOC-1:ep2"
    assert "Rule: Scan" in fields["raw_assertion"]


def test_unknown_severity_is_medium_not_info():
    assert intake_fields({"id": "x"}, None, None, "p1")["severity"] is Severity.MEDIUM


def test_close_code_never_enters_the_alert_text():
    row = ROW | {"source_close_code": "false_positive", "close": {"code": "false_positive"}}
    assert "false_positive" not in intake_fields(row, BRIEF, None, "p1")["raw_assertion"]


def test_entities_map_known_kinds_dedupe_and_skip_the_rest():
    items = [
        {"kind": "IP", "value": "10.0.0.1"},
        {"kind": "ip", "value": "10.0.0.1"},
        {"kind": "hostname", "value": "ws-1"},
        {"kind": "sha256", "value": "ab" * 32},
        {"kind": "registry_key", "value": "HKLM\\x"},
        {"kind": "user", "value": ""},
        "junk",
    ]
    got = entities({"items": items})
    assert [e.kind for e in got] == [EntityKind.IP, EntityKind.HOST, EntityKind.FILE_HASH]


def test_entities_are_bounded():
    items = [{"kind": "ip", "value": f"10.0.{i // 256}.{i % 256}"} for i in range(500)]
    assert len(entities({"items": items})) == MAX_ENTITIES
