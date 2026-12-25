"""Minimal SPK-01 client used by the stand-in Zeek log writer.

Wire format (big endian), mirroring ``src/connector/include/probe/connector/frames.hpp``:

  request:  u32 length | u8 version(1) | u8 type(0x01) | u64 seq |
            u16 stream_len | stream | u32 payload_len | payload(JSON)
  response: u32 length | u8 version(1) | u8 type(0x02 ACK / 0x03 ERROR) |
            u64 seq | u64 epoch | u16 code | u16 message_len | message
"""

from __future__ import annotations

import json
import socket
import struct
import time

PROTOCOL_VERSION = 1
TYPE_DATA = 0x01
TYPE_ACK = 0x02
TYPE_ERROR = 0x03

CODE_OK = 0
CODE_KAFKA_UNAVAILABLE = 1
CODE_BACKPRESSURE = 2
CODE_INTERNAL = 3
CODE_PROTOCOL = 4
CODE_CONNECTOR_STOPPING = 5

LENGTH = struct.Struct("!I")
# len 前缀之后的响应体：ver u8 | type u8 | seq u64 | epoch u64 | code u16 | mlen u16
RESPONSE_HEAD = struct.Struct("!BBQQHH")


class SpkError(RuntimeError):
    pass


def connect_unix(path: str, timeout: float = 30.0) -> socket.socket:
    deadline = time.monotonic() + timeout
    last_error: Exception | None = None
    while time.monotonic() < deadline:
        client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        client.settimeout(10.0)
        try:
            client.connect(path)
            return client
        except OSError as exc:
            last_error = exc
            client.close()
            time.sleep(0.05)
    raise SpkError(f"cannot connect to {path}: {last_error}")


def encode_request(seq: int, stream: str, record: dict) -> bytes:
    stream_bytes = stream.encode("utf-8")
    payload = json.dumps(record, separators=(",", ":")).encode("utf-8")
    body = (
        struct.pack("!BBQ", PROTOCOL_VERSION, TYPE_DATA, seq)
        + struct.pack("!H", len(stream_bytes))
        + stream_bytes
        + struct.pack("!I", len(payload))
        + payload
    )
    return struct.pack("!I", len(body)) + body


def _recv_exact(client: socket.socket, size: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < size:
        chunk = client.recv(size - len(chunks))
        if not chunk:
            raise SpkError("connector closed the connection")
        chunks += chunk
    return bytes(chunks)


def read_response(client: socket.socket) -> dict:
    (length,) = LENGTH.unpack(_recv_exact(client, LENGTH.size))
    if length < RESPONSE_HEAD.size:
        raise SpkError(f"response length {length} is too small")
    body = _recv_exact(client, length)
    version, frame_type, seq, epoch, code, message_len = RESPONSE_HEAD.unpack(
        body[:RESPONSE_HEAD.size]
    )
    message = body[RESPONSE_HEAD.size:RESPONSE_HEAD.size + message_len]
    if version != PROTOCOL_VERSION:
        raise SpkError(f"unexpected response version {version}")
    return {
        "type": frame_type,
        "seq": seq,
        "epoch": epoch,
        "code": code,
        "message": message.decode("utf-8", "replace"),
    }


def send_record(
    client: socket.socket,
    seq: int,
    stream: str,
    record: dict,
    *,
    attempts: int = 100,
) -> dict:
    """Send one record, retrying on BACKPRESSURE; return the final response."""
    request = encode_request(seq, stream, record)
    for _ in range(attempts):
        client.sendall(request)
        response = read_response(client)
        while response["seq"] != seq:
            # The connector may ACK an earlier frame first; skip it.
            response = read_response(client)
        if response["type"] == TYPE_ERROR and response["code"] == CODE_BACKPRESSURE:
            time.sleep(0.02)
            continue
        return response
    raise SpkError(f"frame {seq} still back-pressured after {attempts} attempts")
