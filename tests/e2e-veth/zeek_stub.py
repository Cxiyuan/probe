#!/usr/bin/env python3
"""Stand-in for Zeek in the veth E2E harness.

Two jobs, mirroring how a real Zeek deployment is wired:

* it lives inside the probe dispatch netns and reads Ethernet frames from the
  peer veth through AF_PACKET, recording them as JSON lines;
* on request it replays a fixed set of Zeek log records over SPK-01 to the real
  ``probe-connector`` (one stream per record), so the connector/envelope/mock
  Kafka path is exercised without running Zeek.

A ``pause`` control file stops frame reads to emulate a slow/blocked reader;
``paused``/``resumed`` markers make the state observable for the harness.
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

from framelib import ETH_P_ALL, parse_frame
from spk01 import CODE_OK, TYPE_ACK, SpkError, connect_unix, send_record

STOP = threading.Event()


def atomic_write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(path.name + ".tmp")
    temp.write_text(text, encoding="utf-8")
    os.replace(temp, path)


def append_jsonl(handle, record: dict) -> None:
    handle.write(json.dumps(record, separators=(",", ":")) + "\n")
    handle.flush()


def read_frames(args: argparse.Namespace) -> None:
    control = Path(args.control_dir)
    control.mkdir(parents=True, exist_ok=True)
    pause_file = control / "pause"
    paused_marker = control / "paused"
    resumed_marker = control / "resumed"
    try:
        resumed_marker.unlink()
    except FileNotFoundError:
        pass
    frames_path = Path(args.frames)
    frames_path.parent.mkdir(parents=True, exist_ok=True)
    packet_socket: socket.socket | None = None
    bound_index = 0
    with frames_path.open("a", encoding="utf-8") as output:
        while not STOP.is_set():
            # The harness deletes and recreates the dispatch veth between
            # probe starts, so the AF_PACKET socket has to follow the peer's
            # ifindex; a socket bound to a deleted ifindex silently stops
            # receiving.
            try:
                current_index = socket.if_nametoindex(args.iface)
            except OSError:
                current_index = 0
            if packet_socket is not None and current_index != bound_index:
                packet_socket.close()
                packet_socket = None
                bound_index = 0
            if packet_socket is None:
                if current_index == 0:
                    time.sleep(0.05)
                    continue
                candidate: socket.socket | None = None
                try:
                    candidate = socket.socket(
                        socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL)
                    )
                    # The harness pushes up to 1600 frames at a time and this
                    # stand-in parses/writes them in Python, so give the socket
                    # a receive buffer that absorbs scheduling jitter instead
                    # of dropping frames in the kernel. SO_RCVBUFFORCE bypasses
                    # rmem_max; the process runs as root in the harness netns.
                    force = getattr(socket, "SO_RCVBUFFORCE", None)
                    if force is not None:
                        try:
                            candidate.setsockopt(socket.SOL_SOCKET, force, 4 << 20)
                        except OSError:
                            candidate.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
                    else:
                        candidate.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
                    candidate.bind((args.iface, 0))
                    candidate.settimeout(0.2)
                except OSError:
                    if candidate is not None:
                        candidate.close()
                    time.sleep(0.05)
                    continue
                packet_socket = candidate
                bound_index = current_index
                atomic_write(
                    Path(args.ready),
                    json.dumps({"iface": args.iface, "ifindex": current_index}) + "\n",
                )
            if pause_file.exists():
                if not paused_marker.exists():
                    atomic_write(paused_marker, "paused\n")
                time.sleep(0.02)
                continue
            if paused_marker.exists():
                try:
                    paused_marker.unlink()
                except FileNotFoundError:
                    pass
                atomic_write(resumed_marker, "resumed\n")
            try:
                data, _ = packet_socket.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                packet_socket.close()
                packet_socket = None
                bound_index = 0
                continue
            record = parse_frame(data)
            record["ts"] = time.time()
            append_jsonl(output, record)
    if packet_socket is not None:
        packet_socket.close()


def send_logs(args: argparse.Namespace) -> dict:
    trigger = Path(args.trigger)
    deadline = time.monotonic() + 180.0
    while not STOP.is_set() and not trigger.exists():
        if time.monotonic() > deadline:
            return {"ok": False, "error": "timed out waiting for the log trigger"}
        time.sleep(0.05)
    if STOP.is_set():
        return {"ok": False, "error": "stopped before the log trigger"}

    samples = json.loads(Path(args.samples).read_text(encoding="utf-8"))
    result: dict = {"ok": False, "responses": []}
    try:
        client = connect_unix(args.connector_socket, timeout=120.0)
    except (OSError, SpkError) as exc:
        result["error"] = str(exc)
        return result
    try:
        for seq, sample in enumerate(samples, start=1):
            try:
                response = send_record(client, seq, sample["stream"], sample["record"])
            except (OSError, SpkError) as exc:
                result["error"] = f"seq {seq}: {exc}"
                return result
            result["responses"].append(
                {
                    "seq": seq,
                    "stream": sample["stream"],
                    "type": response["type"],
                    "code": response["code"],
                    "message": response["message"],
                }
            )
            if response["type"] != TYPE_ACK or response["code"] != CODE_OK:
                result["error"] = f"seq {seq} was not ACKed with OK: {response}"
                return result
        result["ok"] = True
        return result
    finally:
        client.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="stand-in Zeek endpoint")
    parser.add_argument("--iface", required=True)
    parser.add_argument("--frames", required=True)
    parser.add_argument("--ready", required=True)
    parser.add_argument("--control-dir", required=True)
    parser.add_argument("--samples", required=True)
    parser.add_argument("--trigger", required=True)
    parser.add_argument("--writer-result", required=True)
    parser.add_argument("--connector-socket", required=True)
    parser.add_argument("--pidfile", required=True)
    args = parser.parse_args(argv)

    atomic_write(Path(args.pidfile), f"{os.getpid()}\n")
    signal.signal(signal.SIGTERM, lambda *_: STOP.set())
    signal.signal(signal.SIGINT, lambda *_: STOP.set())

    reader = threading.Thread(target=read_frames, args=(args,), daemon=True)
    reader.start()

    result = send_logs(args)
    atomic_write(Path(args.writer_result), json.dumps(result, indent=2) + "\n")
    if not result.get("ok"):
        print(f"zeek_stub: writer failed: {result.get('error')}", file=sys.stderr, flush=True)

    while not STOP.wait(0.2):
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
