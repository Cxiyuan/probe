"""协议层：帧读取、严格解析、错误封套与 64 KiB 上限。"""

from __future__ import annotations

import json

import pytest

from probe_helper import protocol
from probe_helper.protocol import (
    BAD_JSON,
    FRAME_TOO_LARGE,
    INVALID_PARAMS,
    INVALID_REQUEST,
    MAX_FRAME_BYTES,
    STATUS_FOR_CODE,
    UNKNOWN_ACTION,
    ProtocolError,
    Response,
    WireError,
    encode_response,
    error_response,
    ok_response,
    parse_request,
    read_frame,
)


def frame(payload: object) -> bytes:
    return json.dumps(payload).encode("utf-8") + b"\n"


def test_parse_request_defaults_params_to_empty_object() -> None:
    request = parse_request(b'{"id":"a1","action":"ping"}')
    assert request.id == "a1"
    assert request.action == "ping"
    assert request.params == {}


def test_parse_request_accepts_params_and_unicode_id() -> None:
    request = parse_request(frame({"id": "请求-1", "action": "config.validate", "params": {"path": "/x"}}))
    assert request.id == "请求-1"
    assert request.params == {"path": "/x"}


@pytest.mark.parametrize(
    ("raw", "code"),
    [
        (b'{"id":"a","action":"ping"', BAD_JSON),
        (b"\xff\xfe{}", BAD_JSON),
        (b"[]", INVALID_REQUEST),
        (b'"ping"', INVALID_REQUEST),
        (b"{}", INVALID_REQUEST),
        (b'{"action":"ping"}', INVALID_REQUEST),
        (b'{"id":1,"action":"ping"}', INVALID_REQUEST),
        (b'{"id":"","action":"ping"}', INVALID_REQUEST),
        (b'{"id":" padded ","action":"ping"}', INVALID_REQUEST),
        (b'{"id":"a\\u0000b","action":"ping"}', INVALID_REQUEST),
        (b'{"id":"a","action":"Ping"}', INVALID_REQUEST),
        (b'{"id":"a","action":"config validate"}', INVALID_REQUEST),
        (b'{"id":"a","action":"config.*"}', INVALID_REQUEST),
        (b'{"id":"a","action":""}', INVALID_REQUEST),
        (b'{"id":"a","action":"ping","extra":1}', INVALID_REQUEST),
        (b'{"id":"a","action":"ping","params":[]}', INVALID_PARAMS),
        (b'{"id":"a","action":"ping","params":"x"}', INVALID_PARAMS),
    ],
)
def test_parse_request_rejects_bad_frames(raw: bytes, code: str) -> None:
    with pytest.raises(ProtocolError) as excinfo:
        parse_request(raw)
    assert excinfo.value.code == code


def test_parse_request_rejects_overlong_id_and_action() -> None:
    with pytest.raises(ProtocolError) as excinfo:
        parse_request(frame({"id": "a" * 200, "action": "ping"}))
    assert excinfo.value.code == INVALID_REQUEST

    with pytest.raises(ProtocolError) as excinfo:
        parse_request(frame({"id": "a", "action": "a" * 200}))
    assert excinfo.value.code == INVALID_REQUEST


def test_parse_request_rejects_oversized_frame() -> None:
    raw = b'{"id":"a","action":"ping","params":{"x":"' + b"a" * MAX_FRAME_BYTES + b'"}}'
    with pytest.raises(ProtocolError) as excinfo:
        parse_request(raw)
    assert excinfo.value.code == FRAME_TOO_LARGE


def test_parse_request_does_not_echo_payload_in_errors() -> None:
    secret = "s3cr3t-token-value"
    with pytest.raises(ProtocolError) as excinfo:
        parse_request(frame({"id": "a", "action": "ping", "token": secret}))
    assert secret not in str(excinfo.value)
    assert "token" in str(excinfo.value)


def test_read_frame_split_chunks() -> None:
    chunks = [b'{"id":"a",', b'"action":"ping"}', b"\n", b"trailing"]
    remaining = list(chunks)

    def recv(_size: int) -> bytes:
        return remaining.pop(0) if remaining else b""

    assert read_frame(recv) == b'{"id":"a","action":"ping"}'


def test_read_frame_without_newline_fails() -> None:
    def recv(_size: int) -> bytes:
        return b""

    with pytest.raises(ProtocolError) as excinfo:
        read_frame(recv)
    assert excinfo.value.code == INVALID_REQUEST


def test_read_frame_too_large_fails_without_newline() -> None:
    payload = [b"x" * 4096 for _ in range(20)]

    def recv(_size: int) -> bytes:
        return payload.pop(0) if payload else b""

    with pytest.raises(ProtocolError) as excinfo:
        read_frame(recv, max_bytes=1024)
    assert excinfo.value.code == FRAME_TOO_LARGE


def test_read_frame_accepts_exact_limit() -> None:
    body = b"a" * 8
    data = [body, b"\n"]

    def recv(_size: int) -> bytes:
        return data.pop(0) if data else b""

    assert read_frame(recv, max_bytes=8) == body


def test_read_frame_budget_is_per_frame_not_per_chunk() -> None:
    """慢速分片（每个字节都在“单次超时”内）也必须在总预算内失败（QA S4）。"""

    clock = {"now": 0.0}

    def mono() -> float:
        return clock["now"]

    chunks = [bytes([byte]) for byte in b'{"id":"a","action":"ping"}\n']

    def recv(_size: int) -> bytes:
        # 每次 recv 只花 0.3s：单次看都小于 1.0s 的预算，但整帧永远读不完。
        clock["now"] += 0.3
        return chunks.pop(0)

    with pytest.raises(TimeoutError):
        read_frame(recv, timeout_s=1.0, mono=mono)

    # 预算是 1.0s：4 次 recv（1.2s）之内必须已经放弃，而不是一直读下去。
    assert clock["now"] <= 1.5
    assert chunks, "the deadline must fire before the frame is complete"


def test_read_frame_hands_the_remaining_budget_to_the_socket() -> None:
    clock = {"now": 0.0}
    observed: list[float] = []
    chunks = [b'{"id":"a"', b',"action":"ping"}', b"\n"]

    def mono() -> float:
        return clock["now"]

    def prepare(remaining: float) -> None:
        observed.append(remaining)
        # 每次 recv 实际用了 0.25s（prepare → recv 之间）。
        clock["now"] += 0.25

    def recv(_size: int) -> bytes:
        return chunks.pop(0)

    frame_bytes = read_frame(recv, timeout_s=2.0, prepare=prepare, mono=mono)
    assert frame_bytes == b'{"id":"a","action":"ping"}'
    assert observed == pytest.approx([2.0, 1.75, 1.5])


def test_read_frame_without_a_timeout_never_prepares_the_socket() -> None:
    calls: list[float] = []
    chunks = [b"abc", b"\n"]

    def prepare(remaining: float) -> None:
        calls.append(remaining)

    def recv(_size: int) -> bytes:
        return chunks.pop(0)

    assert read_frame(recv, prepare=prepare) == b"abc"
    assert calls == []


def test_ok_response_envelope() -> None:
    response = ok_response("a1", {"pong": True})
    payload = json.loads(encode_response(response))
    assert payload == {"id": "a1", "ok": True, "result": {"pong": True}, "error": None}


def test_error_response_envelope() -> None:
    response = error_response("a1", UNKNOWN_ACTION, "unknown action 'x'")
    payload = json.loads(encode_response(response))
    assert payload == {
        "id": "a1",
        "ok": False,
        "result": None,
        "error": {"code": UNKNOWN_ACTION, "message": "unknown action 'x'"},
    }


def test_encode_response_is_one_newline_terminated_line() -> None:
    raw = encode_response(ok_response("a", {"note": "多行\n文本"}))
    assert raw.endswith(b"\n")
    assert raw.count(b"\n") == 1
    assert isinstance(raw, bytes)


def test_encode_response_degrades_when_too_large() -> None:
    big = ok_response("a", {"blob": "x" * 5000})
    payload = json.loads(encode_response(big, max_bytes=1024))
    assert payload["ok"] is False
    assert payload["id"] == "a"
    assert payload["error"]["code"] == protocol.RESPONSE_TOO_LARGE


def test_encode_response_last_resort_drops_id() -> None:
    payload = json.loads(encode_response(Response(id="a", ok=True, result={}), max_bytes=10))
    assert payload["id"] is None
    assert payload["error"]["code"] == protocol.RESPONSE_TOO_LARGE


def test_status_table_covers_every_code() -> None:
    codes = {
        protocol.BAD_JSON,
        protocol.FRAME_TOO_LARGE,
        protocol.INVALID_REQUEST,
        protocol.UNKNOWN_ACTION,
        protocol.INVALID_PARAMS,
        protocol.PATH_NOT_ALLOWED,
        protocol.PEER_NOT_ALLOWED,
        protocol.REQUEST_TIMEOUT,
        protocol.UNSUPPORTED,
        protocol.UPSTREAM_FAILED,
        protocol.UPSTREAM_TIMEOUT,
        protocol.INTERNAL_ERROR,
        protocol.RESPONSE_TOO_LARGE,
    }
    assert codes <= set(STATUS_FOR_CODE)


def test_wire_error_json() -> None:
    assert WireError("x", "y").to_json() == {"code": "x", "message": "y"}
