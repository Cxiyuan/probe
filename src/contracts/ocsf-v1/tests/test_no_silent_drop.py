"""Every source field is mapped or explicitly preserved; nothing vanishes."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from probe_ocsf.mapper import map_record
from support import (
    EXPECTED_MAPPED,
    EXPECTED_UNMAPPED,
    FALLBACK_CASE,
    RAW_FIXTURES,
    flatten,
    load_json,
)


def _leaf_value(document: Any, path: str) -> Any:
    current = document
    for part in path.split("."):
        current = current[part]
    return current


def test_mapping_partitions_every_source_leaf(fixtures_dir: Path):
    for stream, (raw_rel, event_rel) in RAW_FIXTURES.items():
        raw = load_json(fixtures_dir / raw_rel)
        expected = load_json(fixtures_dir / event_rel)
        event = map_record(stream, raw, probe_id="probe-01", event_id=expected["event_id"])
        leaves = {path for path, _ in flatten(raw)}
        unmapped = set((event["payload"] or {}).get("unmapped", {}))
        mapped = leaves - unmapped
        assert unmapped == EXPECTED_UNMAPPED[stream], stream
        assert mapped == EXPECTED_MAPPED[stream], stream
        assert event["raw"] is None


def test_unmapped_values_are_verbatim(fixtures_dir: Path):
    for stream, (raw_rel, event_rel) in RAW_FIXTURES.items():
        raw = load_json(fixtures_dir / raw_rel)
        expected = load_json(fixtures_dir / event_rel)
        event = map_record(stream, raw, probe_id="probe-01", event_id=expected["event_id"])
        unmapped = (event["payload"] or {}).get("unmapped", {})
        for path, value in unmapped.items():
            assert value == _leaf_value(raw, path), f"{stream}:{path}"


def test_mapped_envelope_fields_are_not_duplicated_in_payload(fixtures_dir: Path):
    for stream, (raw_rel, event_rel) in RAW_FIXTURES.items():
        raw = load_json(fixtures_dir / raw_rel)
        expected = load_json(fixtures_dir / event_rel)
        event = map_record(stream, raw, probe_id="probe-01", event_id=expected["event_id"])
        payload = event["payload"]
        for key in ("community_id", "zeek_uid", "flow_id", "event_id", "probe_id"):
            assert key not in payload, f"{stream}:{key}"
        connection_info = payload.get("connection_info", {})
        assert "community_id" not in connection_info
        assert "community_uid" not in connection_info
        unmapped = payload.get("unmapped", {})
        assert "uid" not in unmapped
        assert "community_id" not in unmapped
        assert "ts" not in unmapped
        assert "timestamp" not in unmapped


def test_wrong_typed_known_fields_stay_in_unmapped(fixtures_dir: Path):
    raw = load_json(fixtures_dir / "raw" / "zeek" / "conn.json")
    raw["orig_bytes"] = "not-an-integer"
    raw["duration"] = -1
    event = map_record("conn", raw, probe_id="probe-01")
    payload = event["payload"]
    assert payload["unmapped"]["orig_bytes"] == "not-an-integer"
    assert payload["unmapped"]["duration"] == -1
    assert payload["traffic"]["bytes"] is None
    assert "orig_bytes" not in payload["probe"]["zeek"]
    assert "duration" not in payload["probe"]["zeek"]


def test_raw_fallback_preserves_the_whole_record(fixtures_dir: Path):
    stream, raw_rel, event_rel = FALLBACK_CASE
    raw = load_json(fixtures_dir / raw_rel)
    expected = load_json(fixtures_dir / event_rel)
    event = map_record(stream, raw, probe_id="probe-01", event_id=expected["event_id"])
    assert event["payload"] is None
    assert event["raw"] == raw
    assert event["flow_id"] is None
    assert event["community_id"] == raw["community_id"]
    assert event["zeek_uid"] == raw["uid"]
