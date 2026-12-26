"""root helper 的 Unix socket 客户端（asyncio）。

协议见 ``src/helper/DESIGN.md`` §2：一行 JSON 请求、一行 JSON 响应，单帧上限
64 KiB；请求 ``{"id","action","params"}``，响应 ``{"id","ok","result","error"}``。
BFF 只调用登记过的动作（``ACTIONS``），不做通用转发——helper 是特权面，
BFF 这边也必须是没有通配的窄接口。

传输错误分类（路由据此映射成 503/504/502）：

- 连不上（ENOENT/ECONNREFUSED/EACCES）→ ``HelperUnavailable``；
- 连接或整请求超时 → ``HelperTimeout``；
- ``ok=false`` → ``HelperError(code, message, status)``；
- 帧不可解析/id 不匹配 → ``HelperProtocolError``；
- 编码后的请求帧超过 64 KiB → ``HelperRequestTooLarge``（调用方应先限制正文）。
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import secrets
from collections.abc import Mapping
from typing import Any, Final

# 与 helper 的协议常量对齐（helper 先按 64 KiB 拒绝，再解析 JSON）。
MAX_REQUEST_FRAME_BYTES: Final = 64 * 1024
DEFAULT_MAX_RESPONSE_BYTES: Final = 1024 * 1024
# 连接单独限时：socket 不存在时应当立刻失败，不能等满 10s 的整请求预算。
CONNECT_TIMEOUT_S: Final = 2.0

# 冻结的动作白名单（与 helper SPECS 的 v2 动作名逐字一致）。
ACTIONS: Final[frozenset[str]] = frozenset(
    {
        "config.validate_content",
        "config.apply",
        "config.revisions",
        "config.rollback",
        "system.restart_probe",
        # 只读版本清单（T-41）：helper 版本 + `probe --version` 结果 + 升级开关。
        "version",
        "ping",
    }
)

# helper 错误码 → 语义状态（helper 的 STATUS_FOR_CODE，响应封套里不带状态码）。
HELPER_STATUS: Final[dict[str, int]] = {
    "bad_json": 400,
    "frame_too_large": 413,
    "invalid_request": 400,
    "unknown_action": 404,
    "invalid_params": 400,
    "path_not_allowed": 400,
    "invalid_content": 400,
    "revision_conflict": 409,
    "config_invalid": 422,
    "apply_busy": 409,
    "peer_not_allowed": 403,
    "request_timeout": 408,
    "unsupported": 501,
    "upstream_failed": 502,
    "upstream_timeout": 504,
    "internal_error": 500,
    "response_too_large": 500,
}


class HelperError(Exception):
    """helper 明确返回失败（``ok=false``）：code/message 是稳定契约。"""

    def __init__(self, code: str, message: str, status: int = 502) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status = status


class HelperUnavailable(Exception):
    """socket 连不上（不存在/拒绝连接/权限不足）或对端提前关闭。"""


class HelperTimeout(Exception):
    """连接超时或整请求超过 ``helper_timeout_s``。"""


class HelperProtocolError(Exception):
    """响应不是合法帧：非 JSON、字段缺失、id 不匹配、超长。"""


class HelperRequestTooLarge(Exception):
    """编码后的请求帧超过 helper 的 64 KiB 上限。"""


def encode_request(request_id: str, action: str, params: Mapping[str, Any]) -> bytes:
    """编成 helper 读得懂的一行 JSON（不追加多余空白，控制帧长）。"""

    payload = {"id": request_id, "action": action, "params": dict(params)}
    text = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    return text.encode("utf-8") + b"\n"


def parse_response(frame: bytes, request_id: str) -> dict[str, Any]:
    """解析一帧响应；``ok=false`` 抛 ``HelperError``，其余异常一律协议错误。"""

    try:
        payload = json.loads(frame.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HelperProtocolError(f"helper returned an unparsable frame: {exc}") from exc
    if not isinstance(payload, dict):
        raise HelperProtocolError("helper response must be a JSON object")
    # helper 在响应本身超限时会退化成 ``id: null`` 的错误信封，这种情况也要认。
    if payload.get("id") not in (request_id, None):
        raise HelperProtocolError("helper response id does not match the request")

    ok = payload.get("ok")
    if ok is True:
        result = payload.get("result")
        if not isinstance(result, dict):
            raise HelperProtocolError("helper response result must be a JSON object")
        return dict(result)
    if ok is False:
        error = payload.get("error")
        if not isinstance(error, dict):
            raise HelperProtocolError("helper error envelope must be a JSON object")
        code = error.get("code")
        message = error.get("message")
        if not isinstance(code, str) or not isinstance(message, str):
            raise HelperProtocolError("helper error must carry string code and message")
        raise HelperError(code, message, HELPER_STATUS.get(code, 502))
    raise HelperProtocolError("helper response ok must be a boolean")


class HelperClient:
    """一次调用一条连接；不持有长连接，也不在事件循环里做阻塞 IO。"""

    def __init__(
        self,
        socket_path: str,
        *,
        timeout_s: float = 10.0,
        connect_timeout_s: float = CONNECT_TIMEOUT_S,
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
    ) -> None:
        if not socket_path.startswith("/"):
            raise ValueError("helper socket path must be absolute")
        self._socket_path = socket_path
        self._timeout_s = max(0.1, timeout_s)
        self._connect_timeout_s = min(max(0.05, connect_timeout_s), self._timeout_s)
        self._max_response_bytes = max(1024, max_response_bytes)

    @property
    def socket_path(self) -> str:
        return self._socket_path

    @property
    def timeout_s(self) -> float:
        return self._timeout_s

    async def version(self) -> dict[str, Any]:
        """只读版本清单（helper 的 ``version`` 动作，无参数）。

        结果含 ``helper_version``/``probe_bin``/``probe_version``/``probe_error``/
        ``socket``/``actions``/``upgrade_enabled``；``probe --version`` 失败时 helper
        仍然成功（``probe_version=null`` + ``probe_error``），所以调用方不需要为
        「probe 版本查不到」准备错误分支。
        """

        return await self.call("version", {})

    async def call(
        self,
        action: str,
        params: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        if action not in ACTIONS:
            raise ValueError(f"unregistered helper action: {action}")
        request_id = secrets.token_hex(8)
        frame = encode_request(request_id, action, params or {})
        if len(frame) > MAX_REQUEST_FRAME_BYTES:
            raise HelperRequestTooLarge(
                f"{action} request frame is {len(frame)} bytes; "
                f"helper accepts at most {MAX_REQUEST_FRAME_BYTES} bytes per frame"
            )
        try:
            return await asyncio.wait_for(
                self._round_trip(frame, request_id),
                timeout=self._timeout_s,
            )
        except TimeoutError as exc:
            raise HelperTimeout(
                f"helper did not answer {action} within {self._timeout_s:g}s"
            ) from exc

    async def _round_trip(self, frame: bytes, request_id: str) -> dict[str, Any]:
        reader, writer = await self._connect()
        try:
            writer.write(frame)
            await writer.drain()
            response = await self._read_frame(reader)
        except OSError as exc:
            raise HelperUnavailable(
                f"helper connection failed while calling {request_id}: {exc}"
            ) from exc
        finally:
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()
        return parse_response(response, request_id)

    async def _connect(self) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        try:
            return await asyncio.wait_for(
                asyncio.open_unix_connection(
                    self._socket_path,
                    limit=self._max_response_bytes + 1,
                ),
                timeout=self._connect_timeout_s,
            )
        except TimeoutError as exc:
            raise HelperTimeout(
                f"helper connect timed out after {self._connect_timeout_s:g}s"
            ) from exc
        except OSError as exc:
            raise HelperUnavailable(
                f"helper is not available at {self._socket_path}: "
                f"{exc.strerror or exc}"
            ) from exc

    async def _read_frame(self, reader: asyncio.StreamReader) -> bytes:
        try:
            line = await reader.readline()
        except ValueError as exc:  # StreamReader 超限时把 LimitOverrunError 包成 ValueError
            raise HelperProtocolError(
                f"helper response exceeded {self._max_response_bytes} bytes"
            ) from exc
        if not line:
            raise HelperProtocolError("helper closed the connection without a response")
        if not line.endswith(b"\n"):
            raise HelperProtocolError("helper response was not newline terminated")
        # 长度由 StreamReader 的 limit（max_response_bytes + 1）把关，这里只剥换行符。
        return line[:-1]


__all__ = [
    "ACTIONS",
    "CONNECT_TIMEOUT_S",
    "DEFAULT_MAX_RESPONSE_BYTES",
    "HELPER_STATUS",
    "MAX_REQUEST_FRAME_BYTES",
    "HelperClient",
    "HelperError",
    "HelperProtocolError",
    "HelperRequestTooLarge",
    "HelperTimeout",
    "HelperUnavailable",
    "encode_request",
    "parse_response",
]
