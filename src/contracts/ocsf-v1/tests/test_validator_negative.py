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


def test_validator_rejects_an_unknown_topic(fixtures_dir: Path, contract):
    event = load_json(fixtures_dir / "events" / "conn.json")
    result = validate_event(event, topic="probe.unknown.v1", contract=contract)
    assert not result.ok
    assert "topic.unknown" in result.codes()
