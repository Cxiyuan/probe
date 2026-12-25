"""Command line entry points for the contract validator and mock consumer.

Examples (run with ``PYTHONPATH=src/contracts/ocsf-v1/tools``):

    python -m probe_ocsf.cli validate fixtures/events/conn.json
    python -m probe_ocsf.cli consume --topics-dir fixtures/topics
    python -m probe_ocsf.cli map --stream conn --record fixtures/raw/zeek/conn.json
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Sequence

from .contract import CONTRACT
from .mapper import map_record
from .mock_consumer import consume_topic_dir, reports_ok
from .validator import validate_event


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.command == "validate":
        return _validate(args.paths, args.topic)
    if args.command == "consume":
        return _consume(args.topics_dir)
    if args.command == "map":
        return _map(args)
    parser.error("unknown command")
    return 2


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="probe-ocsf",
        description="Validate probe OCSF v1 events and consume the two mock topics.",
    )
    commands = parser.add_subparsers(dest="command", required=True)

    validate_parser = commands.add_parser(
        "validate", help="validate one or more envelope events"
    )
    validate_parser.add_argument(
        "paths", nargs="+", type=Path, help="event JSON file(s)"
    )
    validate_parser.add_argument(
        "--topic",
        choices=sorted(CONTRACT.data["topics"]),
        help="also enforce that the event is allowed on this topic",
    )

    consume_parser = commands.add_parser(
        "consume", help="consume both contract topics from fixture NDJSON files"
    )
    consume_parser.add_argument(
        "--topics-dir",
        type=Path,
        default=CONTRACT.dir / "fixtures" / "topics",
        help="directory containing <topic>.ndjson fixture streams",
    )

    map_parser = commands.add_parser(
        "map", help="map one raw Zeek/Suricata record to an envelope event"
    )
    map_parser.add_argument(
        "--stream",
        required=True,
        choices=["conn", "dns", "http", "ssl", "files", "alert"],
    )
    map_parser.add_argument("--record", type=Path, required=True)
    map_parser.add_argument("--probe-id", default="probe-01")
    map_parser.add_argument(
        "--event-id",
        help="fixed 26-character ULID; generated from observed_at when omitted",
    )
    return parser


def _validate(paths: Sequence[Path], topic: str | None) -> int:
    all_ok = True
    reports: list[dict[str, Any]] = []
    for path in paths:
        event = _load_json(path)
        result = validate_event(event, topic=topic)
        all_ok = all_ok and result.ok
        reports.append({"file": str(path), **result.as_dict()})
    _print_json(reports)
    return 0 if all_ok else 1


def _consume(topics_dir: Path) -> int:
    reports = consume_topic_dir(topics_dir)
    payload = {
        "ok": reports_ok(reports),
        "topics": [report.as_dict() for report in reports],
    }
    _print_json(payload)
    return 0 if payload["ok"] else 1


def _map(args: argparse.Namespace) -> int:
    record = _load_json(args.record)
    event = map_record(
        args.stream,
        record,
        probe_id=args.probe_id,
        event_id=args.event_id,
        contract=CONTRACT,
    )
    _print_json(event)
    result = validate_event(event, topic=CONTRACT.topic_for(event["event_type"]))
    if not result.ok:
        print(json.dumps(result.as_dict(), indent=2, ensure_ascii=False), file=sys.stderr)
        return 1
    return 0


def _load_json(path: Path | str) -> Any:
    path = Path(path)
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise SystemExit(f"cannot read {path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise SystemExit(f"invalid JSON in {path}: {exc}") from exc


def _print_json(value: Any) -> None:
    json.dump(value, sys.stdout, indent=2, ensure_ascii=False)
    sys.stdout.write("\n")


if __name__ == "__main__":
    raise SystemExit(main())
