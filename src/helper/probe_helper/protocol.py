"""帧协议：单请求单响应 JSON，``\\n`` 结尾，单帧上限 64 KiB。

设计要点（完整说明见 ``DESIGN.md``）：

* 请求 ``{"id","action","params"}``，参数缺失按 ``{}`` 处理；未知字段一律拒绝，
  避免“客户端以为生效了、服务端其实没看懂”的静默漂移。
* 响应 ``{"id","ok","result","error"}``；``ok=true`` 时 ``error`` 必为 ``null``，
  ``ok=false`` 时 ``result`` 必为 ``null``。
* 错误体只回 ``{"code","message"}``，不回显请求原文：拒绝把 BFF 传来的
  配置正文、token 之类写进 journald。
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Final

MAX_FRAME_BYTES: Final = 64 * 1024
MAX_ID_CHARS: Final = 128
MAX_ACTION_CHARS: Final = 64
_ID_FIELDS: Final = frozenset({"id", "action", "params"})
_ACTION_CHARS: Final = frozenset("abcdefghijklmnopqrstuvwxyz0123456789_.")
_ACTION_HEAD: Final = frozenset("abcdefghijklmnopqrstuvwxyz")

# 错误码：稳定契约，BFF 侧按 code 分支，不要按 message 匹配。
BAD_JSON: Final = "bad_json"
FRAME_TOO_LARGE: Final = "frame_too_large"
INVALID_REQUEST: Final = "invalid_request"
UNKNOWN_ACTION: Final = "unknown_action"
INVALID_PARAMS: Final = "invalid_params"
PATH_NOT_ALLOWED: Final = "path_not_allowed"
INVALID_CONTENT: Final = "invalid_content"
REVISION_CONFLICT: Final = "revision_conflict"
CONFIG_INVALID: Final = "config_invalid"
APPLY_BUSY: Final = "apply_busy"
PEER_NOT_ALLOWED: Final = "peer_not_allowed"
REQUEST_TIMEOUT: Final = "request_timeout"
UNSUPPORTED: Final = "unsupported"
UPSTREAM_FAILED: Final = "upstream_failed"
UPSTREAM_TIMEOUT: Final = "upstream_timeout"
INTERNAL_ERROR: Final = "internal_error"
RESPONSE_TOO_LARGE: Final = "response_too_large"

# 错误码 → 语义状态码（与 HTTP 对齐，便于 BFF 直接映射成自己的响应）。
STATUS_FOR_CODE: Final[dict[str, int]] = {
    BAD_JSON: 400,
    FRAME_TOO_LARGE: 413,
    INVALID_REQUEST: 400,
    UNKNOWN_ACTION: 404,
    INVALID_PARAMS: 400,
    PATH_NOT_ALLOWED: 400,
    INVALID_CONTENT: 400,
    REVISION_CONFLICT: 409,
    CONFIG_INVALID: 422,
    APPLY_BUSY: 409,
    PEER_NOT_ALLOWED: 403,
    REQUEST_TIMEOUT: 408,
    UNSUPPORTED: 501,
    UPSTREAM_FAILED: 502,
    UPSTREAM_TIMEOUT: 504,
    INTERNAL_ERROR: 500,
    RESPONSE_TOO_LARGE: 500,
}


class ProtocolError(Exception):
    """协议层/动作层统一的失败：带稳定 ``code`` 与语义 ``status``。"""

    def __init__(self, code: str, message: str, *, status: int | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status = STATUS_FOR_CODE.get(code, 400) if status is None else status

    def __str__(self) -> str:
        return f"{self.code}: {self.message}"


@dataclass(frozen=True)
class Request:
    id: str
    action: str
    params: dict[str, Any]


@dataclass(frozen=True)
class WireError:
    code: str
    message: str

    def to_json(self) -> dict[str, str]:
        return {"code": self.code, "message": self.message}


@dataclass(frozen=True)
class Response:
    id: str | None
    ok: bool
    result: dict[str, Any] | None = None
    error: WireError | None = None

    def to_json(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "ok": self.ok,
            "result": self.result,
            "error": None if self.error is None else self.error.to_json(),
        }


def ok_response(request_id: str, result: dict[str, Any]) -> Response:
    return Response(id=request_id, ok=True, result=result, error=None)


def error_response(request_id: str | None, code: str, message: str) -> Response:
    """构造失败信封；语义状态码由 ``STATUS_FOR_CODE`` 决定，不上线。"""

    return Response(id=request_id, ok=False, result=None, error=WireError(code, message))


def encode_response(response: Response, *, max_bytes: int = MAX_FRAME_BYTES) -> bytes:
    """把响应编成一行 JSON；超限时退化成 ``response_too_large`` 错误信封。"""

    payload = _dump(response.to_json())
    if len(payload) <= max_bytes:
        return payload
    fallback = error_response(
        response.id,
        RESPONSE_TOO_LARGE,
        "response exceeded the frame limit and was dropped",
    )
    payload = _dump(fallback.to_json())
    if len(payload) <= max_bytes:
        return payload
    tiny = error_response(None, RESPONSE_TOO_LARGE, "response exceeded the frame limit")
    return _dump(tiny.to_json())


def _dump(payload: dict[str, Any]) -> bytes:
    text = json.dumps(payload, ensure_ascii=False, separators=(",", ":"), sort_keys=False)
    return text.encode("utf-8") + b"\n"


def read_frame(
    recv: Callable[[int], bytes],
    *,
    max_bytes: int = MAX_FRAME_BYTES,
    timeout_s: float | None = None,
    prepare: Callable[[float], None] | None = None,
    mono: Callable[[], float] = time.monotonic,
) -> bytes:
    """读到 ``\\n`` 为止的一帧（不含换行）。

    ``recv`` 传 ``socket.recv`` 即可，也可以注入测试替身。超限立即失败，
    不会为了找换行符把内存读爆。

    ``timeout_s`` 是**整帧**的总预算，不是每次 ``recv`` 的预算（QA S4）：每读一次
    之前都用 ``mono()`` 重新算剩余时间，并通过 ``prepare(remaining)`` 把它交给
    socket（``conn.settimeout``）。慢速分片攻击（每个字节都在“单次超时”内到达，
    但整帧永远读不完）因此无法把连接拖成永久半开。预算耗尽抛 ``TimeoutError``，
    由调用方关闭连接。
    """

    deadline = None if timeout_s is None else mono() + timeout_s
    buffer = bytearray()
    while True:
        size = min(4096, max_bytes + 1 - len(buffer))
        if deadline is not None:
            remaining = deadline - mono()
            if remaining <= 0:
                raise TimeoutError("timed out while reading the frame")
            if prepare is not None:
                prepare(remaining)
        chunk = recv(size)
        if not chunk:
            raise ProtocolError(
                INVALID_REQUEST,
                "connection closed before the frame was terminated by a newline",
            )
        buffer.extend(chunk)
        newline = buffer.find(b"\n")
        if newline >= 0:
            frame = bytes(buffer[:newline])
            if len(frame) > max_bytes:
                raise ProtocolError(FRAME_TOO_LARGE, f"frame exceeds {max_bytes} bytes")
            return frame
        if len(buffer) > max_bytes:
            raise ProtocolError(FRAME_TOO_LARGE, f"frame exceeds {max_bytes} bytes")


def parse_request(frame: bytes, *, max_bytes: int = MAX_FRAME_BYTES) -> Request:
    """解析并严格校验请求帧。"""

    if len(frame) > max_bytes:
        raise ProtocolError(FRAME_TOO_LARGE, f"frame exceeds {max_bytes} bytes")
    try:
        text = frame.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ProtocolError(BAD_JSON, f"frame is not valid UTF-8 ({exc.reason})") from exc
    try:
        payload = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ProtocolError(BAD_JSON, f"frame is not valid JSON ({exc.msg})") from exc
    if not isinstance(payload, dict):
        raise ProtocolError(INVALID_REQUEST, "frame must be a JSON object")

    unknown = sorted(str(key) for key in payload if key not in _ID_FIELDS)
    if unknown:
        raise ProtocolError(INVALID_REQUEST, f"unknown request fields: {', '.join(unknown)}")

    request_id = _require_id(payload.get("id"))
    action = _require_action(payload.get("action"))
    raw_params = payload.get("params", {})
    if not isinstance(raw_params, dict):
        raise ProtocolError(INVALID_PARAMS, "params must be a JSON object")
    params: dict[str, Any] = {}
    for key, value in raw_params.items():
        if not isinstance(key, str):
            raise ProtocolError(INVALID_PARAMS, "params keys must be strings")
        params[key] = value
    return Request(id=request_id, action=action, params=params)


def _require_id(value: Any) -> str:
    if not isinstance(value, str):
        raise ProtocolError(INVALID_REQUEST, "id must be a string")
    if not value or value != value.strip():
        raise ProtocolError(INVALID_REQUEST, "id must be a non-empty string without padding")
    if len(value) > MAX_ID_CHARS:
        raise ProtocolError(INVALID_REQUEST, f"id must be at most {MAX_ID_CHARS} characters")
    if not value.isprintable():
        raise ProtocolError(INVALID_REQUEST, "id must not contain control characters")
    return value


def _require_action(value: Any) -> str:
    if not isinstance(value, str):
        raise ProtocolError(INVALID_REQUEST, "action must be a string")
    if not value or len(value) > MAX_ACTION_CHARS:
        raise ProtocolError(
            INVALID_REQUEST,
            f"action must be 1..{MAX_ACTION_CHARS} characters",
        )
    if value[0] not in _ACTION_HEAD or any(char not in _ACTION_CHARS for char in value):
        raise ProtocolError(
            INVALID_REQUEST,
            "action must match [a-z][a-z0-9_.]* (no wildcards, no arguments)",
        )
    return value


__all__ = [
    "MAX_FRAME_BYTES",
    "STATUS_FOR_CODE",
    "ProtocolError",
    "Request",
    "Response",
    "WireError",
    "encode_response",
    "error_response",
    "ok_response",
    "parse_request",
    "read_frame",
]
