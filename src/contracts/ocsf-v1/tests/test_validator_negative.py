"""Negative cases declared as mutations over the golden events."""

from __future__ import annotations

from pathlib import Path

from probe_ocsf.validator import validate_event
from support import RAW_FIXTURES, apply_case, load_json


def _cases(fixtures_dir: Path):
    manifest = load_json(fixtures_dir / "invalid" / "cases.json")
    names = [case["name"] for case in manifest["cases"]]
    assert len(names) == len(set(names))
    return manifest["cases"]


def test_negative_cases_are_rejected_with_expected_codes(fixtures_dir: Path, contract):
    for case in _cases(fixtures_dir):
        raw_rel, event_rel = RAW_FIXTURES[case["base"]]
        base = load_json(fixtures_dir / event_rel)
        event = apply_case(base, case)
        result = validate_event(event, topic=case.get("topic"), contract=contract)
        missing = set(case["expect"]) - result.codes()
        assert not result.ok, f"{case['name']} was accepted"
        assert not missing, f"{case['name']} missing {sorted(missing)}: {result.as_dict()}"


def test_payload_and_raw_are_mutually_exclusive(fixtures_dir: Path, contract):
    """A mapped payload plus a non-empty raw is rejected by schema and audit code."""
    base = load_json(fixtures_dir / "events" / "conn.json")
    event = apply_case(
        base,
        {"set": {"raw": {"ts": 1798202096.789, "uid": "C1", "proto": "tcp"}}},
    )
    result = validate_event(event, topic="probe.zeek.v1", contract=contract)
    assert not result.ok
    assert "schema.type" in result.codes()
    assert "payload_raw_conflict" in result.codes()
    conflict = [item for item in result.errors if item.code == "payload_raw_conflict"]
    assert conflict and conflict[0].path == "raw"


def test_validator_rejects_an_unknown_topic(fixtures_dir: Path, contract):
    event = load_json(fixtures_dir / "events" / "conn.json")
    result = validate_event(event, topic="probe.unknown.v1", contract=contract)
    assert not result.ok
    assert "topic.unknown" in result.codes()


def test_deprecated_is_src_dst_assignment_known_is_audited_as_unknown(
    fixtures_dir: Path, contract
):
    """DESIGN.md forbids the deprecated field, so it is not a known attribute."""
    for event_type in ("zeek.conn", "zeek.ssl", "zeek.files"):
        assert "is_src_dst_assignment_known" not in contract.known_payload_attributes(
            event_type
        ), event_type
    base = load_json(fixtures_dir / "events" / "conn.json")
    event = apply_case(
        base, {"set": {"payload.is_src_dst_assignment_known": True}}
    )
    result = validate_event(event, topic="probe.zeek.v1", contract=contract)
    assert result.ok
    assert "payload.unknown_attribute" in result.codes()
    assert "is_src_dst_assignment_known" in result.unknown_payload_attributes
