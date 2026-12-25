"""Golden mapping tests for the executable reference mapper."""

from __future__ import annotations

import copy
from pathlib import Path

import pytest

from probe_ocsf.ids import is_ulid, ulid_timestamp_ms
from probe_ocsf.mapper import (
    MappingError,
    UnknownStreamError,
    map_record,
    map_suricata_alert,
    map_zeek,
)
from probe_ocsf.validator import validate_event
from support import FALLBACK_CASE, RAW_FIXTURES, load_json


def test_golden_mapping_matches_checked_in_events(fixtures_dir: Path):
    for stream, (raw_rel, event_rel) in RAW_FIXTURES.items():
        raw = load_json(fixtures_dir / raw_rel)
        expected = load_json(fixtures_dir / event_rel)
        event = map_record(
            stream,
            raw,
            probe_id="probe-01",
            event_id=expected["event_id"],
        )
        assert event == expected, stream


def test_fallback_mapping_matches_checked_in_event(fixtures_dir: Path):
    stream, raw_rel, event_rel = FALLBACK_CASE
    raw = load_json(fixtures_dir / raw_rel)
    expected = load_json(fixtures_dir / event_rel)
    event = map_record(stream, raw, probe_id="probe-01", event_id=expected["event_id"])
    assert event == expected


def test_generated_event_id_uses_observed_time(fixtures_dir: Path):
    raw = load_json(fixtures_dir / "raw" / "zeek" / "conn.json")
    event = map_zeek("conn", raw, probe_id="probe-01")
    assert is_ulid(event["event_id"])
    assert ulid_timestamp_ms(event["event_id"]) == event["payload"]["time"]


def test_mapper_output_validates_for_every_raw_fixture(fixtures_dir: Path, contract):
    fixtures = [
        (stream, raw_rel, event_rel)
        for stream, (raw_rel, event_rel) in RAW_FIXTURES.items()
    ]
    fixtures.append(FALLBACK_CASE)
    for stream, raw_rel, event_rel in fixtures:
        raw = load_json(fixtures_dir / raw_rel)
        expected = load_json(fixtures_dir / event_rel)
        event = map_record(stream, raw, probe_id="probe-01", event_id=expected["event_id"])
        result = validate_event(
            event, topic=contract.topic_for(event["event_type"]), contract=contract
        )
        assert result.ok, f"{stream}: {result.as_dict()}"


def test_unregistered_stream_does_not_invent_an_event_type():
    with pytest.raises(UnknownStreamError):
        map_record("notice", {"ts": 1.0, "uid": "C0"}, probe_id="probe-01")


def test_missing_timestamp_cannot_be_wrapped(fixtures_dir: Path):
    with pytest.raises(MappingError):
        map_zeek("conn", {"uid": "C0"}, probe_id="probe-01")


def test_probe_id_is_required(fixtures_dir: Path):
    raw = load_json(fixtures_dir / "raw" / "zeek" / "conn.json")
    with pytest.raises(ValueError):
        map_zeek("conn", raw, probe_id=" ")


def test_alert_flow_id_is_stringified_and_zeek_uid_is_null(fixtures_dir: Path):
    raw = load_json(fixtures_dir / "raw" / "suricata" / "alert.json")
    event = map_suricata_alert(raw, probe_id="probe-01", event_id="01J00000000000000000000005")
    assert event["flow_id"] == "123456789"
    assert event["zeek_uid"] is None
    assert event["payload"]["finding_info"]["uid"] == "suricata:123456789:1"


def test_files_keeps_full_host_sets_and_representative_fallback(fixtures_dir: Path):
    raw = load_json(fixtures_dir / "raw" / "zeek" / "files.json")
    event = map_zeek("files", raw, probe_id="probe-01")
    payload = event["payload"]
    assert payload["initiator_id"] == 0
    assert payload["probe"]["file"]["tx_hosts"] == ["10.0.0.1", "10.0.0.3"]
    assert payload["probe"]["file"]["rx_hosts"] == ["10.0.0.2"]
    assert payload["src_endpoint"]["ip"] == "10.0.0.1"
    assert payload["dst_endpoint"]["ip"] == "10.0.0.2"
    assert "connection_info" not in payload


def test_http_accepts_legacy_resp_body_len_field(fixtures_dir: Path):
    raw = load_json(fixtures_dir / "raw" / "zeek" / "http.json")
    legacy = copy.deepcopy(raw)
    legacy["resp_body_len"] = legacy.pop("response_body_len")
    event = map_zeek("http", legacy, probe_id="probe-01")
    assert event["payload"]["http_response"]["length"] == 42


def test_dns_numeric_qtype_and_rcode_are_normalized(fixtures_dir: Path):
    raw = load_json(fixtures_dir / "raw" / "zeek" / "dns.json")
    numeric = copy.deepcopy(raw)
    numeric.pop("qtype_name")
    numeric.pop("rcode_name")
    event = map_zeek("dns", numeric, probe_id="probe-01")
    assert event["payload"]["query"] == {"hostname": "example.test", "type": "A"}
    assert event["payload"]["rcode"] == "NOERROR"


def test_unknown_protocol_is_preserved_in_extension(fixtures_dir: Path):
    raw = load_json(fixtures_dir / "raw" / "zeek" / "conn.json")
    icmp = copy.deepcopy(raw)
    icmp["proto"] = "icmp"
    event = map_zeek("conn", icmp, probe_id="probe-01")
    payload = event["payload"]
    assert payload["connection_info"]["protocol_num"] is None
    assert payload["probe"]["zeek"]["proto"] == "icmp"
    assert "proto" not in payload["unmapped"]
