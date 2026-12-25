"""The validator, mapper and mock consumer are executable from CI."""

from __future__ import annotations

import json
from pathlib import Path

from probe_ocsf.cli import main
from support import apply_case, load_json


def test_validate_cli_accepts_golden_event(capsys, fixtures_dir: Path):
    code = main(["validate", str(fixtures_dir / "events" / "conn.json")])
    output = json.loads(capsys.readouterr().out)
    assert code == 0
    assert output[0]["ok"] is True


def test_validate_cli_rejects_invalid_event(capsys, tmp_path: Path, fixtures_dir: Path):
    base = load_json(fixtures_dir / "events" / "conn.json")
    broken = apply_case(base, {"set": {"payload": None, "raw": None}})
    bad_file = tmp_path / "bad.json"
    bad_file.write_text(json.dumps(broken), encoding="utf-8")
    code = main(["validate", str(bad_file)])
    output = json.loads(capsys.readouterr().out)
    assert code == 1
    assert output[0]["ok"] is False


def test_map_cli_matches_golden_event(capsys, fixtures_dir: Path):
    expected = load_json(fixtures_dir / "events" / "conn.json")
    code = main(
        [
            "map",
            "--stream",
            "conn",
            "--record",
            str(fixtures_dir / "raw" / "zeek" / "conn.json"),
            "--event-id",
            expected["event_id"],
        ]
    )
    output = json.loads(capsys.readouterr().out)
    assert code == 0
    assert output == expected


def test_consume_cli_runs_both_topics(capsys, fixtures_dir: Path):
    code = main(["consume", "--topics-dir", str(fixtures_dir / "topics")])
    output = json.loads(capsys.readouterr().out)
    assert code == 0
    assert output["ok"] is True
    assert [topic["topic"] for topic in output["topics"]] == [
        "probe.zeek.v1",
        "probe.suricata.alert.v1",
    ]
