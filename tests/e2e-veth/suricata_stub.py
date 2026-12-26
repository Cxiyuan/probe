#!/usr/bin/env python3
"""Stand-in for the Suricata sidecar's pcap handoff consumer.

It watches the probe handoff directory, reads every complete ``spool-*.pcap``
segment exactly once, records the parsed frames as JSON lines, and (on request)
posts EVE NDJSON records to the real ``probe-connector``. It never opens
``*.part`` files: their appearance in the handoff directory is recorded as a
violation so the harness can fail on it.
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import socket
import sys
import threading
import time
from pathlib import Path

from framelib import iter_pcap, parse_frame

STOP = threading.Event()


def atomic_write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(path.name + ".tmp")
    temp.write_text(text, encoding="utf-8")
    os.replace(temp, path)


def append_jsonl(handle, record: dict) -> None:
    handle.write(json.dumps(record, separators=(",", ":")) + "\n")
    handle.flush()


def watch_handoff(args: argparse.Namespace) -> None:
    handoff = Path(args.handoff_dir)
    frames_path = Path(args.frames)
    frames_path.parent.mkdir(parents=True, exist_ok=True)
    violations_path = Path(args.violations)
    seen: set[str] = set()
    with frames_path.open("a", encoding="utf-8") as output, violations_path.open(
        "a", encoding="utf-8"
    ) as violations:
        while not STOP.is_set():
            try:
                entries = sorted(handoff.iterdir())
            except FileNotFoundError:
                time.sleep(0.05)
                continue
            except OSError:
                time.sleep(0.05)
                continue
            for entry in entries:
                name = entry.name
                if ".part" in name:
                    append_jsonl(violations, {"event": "partial_visible", "name": name})
                    continue
                if not name.startswith("spool-") or not name.endswith(".pcap"):
                    continue
                if name in seen:
                    continue
                try:
                    frames = list(iter_pcap(entry))
                except FileNotFoundError:
                    continue
                except (OSError, ValueError) as exc:
                    seen.add(name)
                    append_jsonl(violations, {"event": "unreadable_segment", "name": name,
                                              "error": str(exc)})
                    continue
                seen.add(name)
                for frame in frames:
                    record = parse_frame(frame)
                    record["file"] = name
                    record["ts"] = time.time()
                    append_jsonl(output, record)
            time.sleep(0.02)


def send_alerts(args: argparse.Namespace) -> dict:
    trigger = Path(args.trigger)
    deadline = time.monotonic() + 180.0
    while not STOP.is_set() and not trigger.exists():
        if time.monotonic() > deadline:
            return {"ok": False, "error": "timed out waiting for the EVE trigger"}
        time.sleep(0.05)
    if STOP.is_set():
        return {"ok": False, "error": "stopped before the EVE trigger"}

    lines = Path(args.samples).read_text(encoding="utf-8").splitlines()
    result: dict = {"ok": False, "sent": 0, "error": None}
    deadline = time.monotonic() + 120.0
    client: socket.socket | None = None
    while client is None and time.monotonic() < deadline and not STOP.is_set():
        candidate = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        candidate.settimeout(10.0)
        try:
            candidate.connect(args.connector_socket)
            client = candidate
        except OSError as exc:
            result["error"] = str(exc)
            candidate.close()
            time.sleep(0.05)
    if client is None:
        return result
    try:
        for line in lines:
            if not line.strip():
                continue
            client.sendall(line.encode("utf-8") + b"\n")
            result["sent"] += 1
        result["ok"] = True
        result["error"] = None
        return result
    except OSError as exc:
        result["error"] = str(exc)
        return result
    finally:
        client.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="stand-in Suricata handoff consumer")
    parser.add_argument("--handoff-dir", required=True)
    parser.add_argument("--frames", required=True)
    parser.add_argument("--violations", required=True)
    parser.add_argument("--samples", required=True)
    parser.add_argument("--trigger", required=True)
    parser.add_argument("--eve-result", required=True)
    parser.add_argument("--connector-socket", required=True)
    args = parser.parse_args(argv)

    signal.signal(signal.SIGTERM, lambda *_: STOP.set())
    signal.signal(signal.SIGINT, lambda *_: STOP.set())

    watcher = threading.Thread(target=watch_handoff, args=(args,), daemon=True)
    watcher.start()

    result = send_alerts(args)
    atomic_write(Path(args.eve_result), json.dumps(result, indent=2) + "\n")
    if not result.get("ok"):
        print(f"suricata_stub: EVE send failed: {result.get('error')}",
              file=sys.stderr, flush=True)

    while not STOP.wait(0.2):
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
