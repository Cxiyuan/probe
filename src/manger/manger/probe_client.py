"""probe HTTP API 客户端。

只允许登记过的路径；不做通用反向代理，避免把 BFF 变成 open proxy。
传输错误映射：超时 → 504 probe_timeout，连接失败 → 502 probe_unreachable。
上游 4xx 不当成传输错误，交给路由按 probe 语义透传。

响应体被 BFF 上限截断，或者声明了 ``content-type: application/json`` 却解析不出
JSON：两者都是「probe 坏了/契约破了」，不是「probe 说了一个错误」，所以统一抛
``ProbeError(502, "probe_invalid_response")``，而不是把它包成 ``{"raw": ...}`` 让
上层当成功数据源（QA P1）。非 JSON 的 content-type 仍然保留 ``raw`` 摘要。
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

import httpx

DEFAULT_MAX_BODY = 1048576
DEFAULT_MAX_CONCURRENCY = 4

# 逐条登记的 probe 路由（方法 + 路径）。这里不提供任何通配，
# 避免 BFF 变成 open proxy；规则单条操作只允许数字 id。
_FIXED_ROUTES: dict[str, frozenset[str]] = {
    "/api/v1/health": frozenset({"GET"}),
    "/api/v1/engines": frozenset({"GET"}),
    "/api/v1/stats": frozenset({"GET"}),
    "/api/v1/config/effective": frozenset({"GET"}),
    "/api/v1/engines/zeek/check": frozenset({"POST"}),
    "/api/v1/filters": frozenset({"GET", "POST"}),
    "/api/v1/filters/delete": frozenset({"POST"}),
}
_FILTER_PREFIX = "/api/v1/filters/"
_FILTER_METHODS = frozenset({"GET", "PUT", "DELETE"})
_FORBIDDEN_PATH_CHARS = frozenset("?#%\\")


def registered_path(method: str, path: str) -> bool:
    """白名单判断：不做路径归一化，含 ``..``/``//``/`?` 等一律拒绝。"""

    if not path.startswith("/") or not path.isascii():
        return False
    if any(char in path for char in _FORBIDDEN_PATH_CHARS):
        return False
    if "//" in path or ".." in path:
        return False
    methods = _FIXED_ROUTES.get(path)
    if methods is not None:
        return method in methods
    if path.startswith(_FILTER_PREFIX):
        tail = path[len(_FILTER_PREFIX) :]
        return method in _FILTER_METHODS and tail.isdigit()
    return False


class ProbeError(Exception):
    """探测侧不可用（连接失败 / 超时 / 响应不可解析）。"""

    def __init__(self, status_code: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message


@dataclass(frozen=True, slots=True)
class ProbeResult:
    status: int
    body: Any


def _decode(content_type: str, raw: bytes, truncated: bool) -> Any:
    """把上游响应体变成 JSON；截断/坏 JSON 是上游契约破，不降级成 ``raw``。

    - ``truncated``：超过 ``max_body`` 被截断，下游拿到的是半截数据，不能当成功；
    - JSON content-type 但解析失败：同样无法信任，也不得让 ``{"raw": ...}``
      伪装成正常响应（UI/aggregate 会当它是 health/stats 数据）。

    非 JSON 的 content-type（例如 ``text/plain``）保留 ``raw`` 摘要：那本来就是
    非结构化内容，不声明 JSON 契约。
    """

    text = raw.decode("utf-8", errors="replace")
    if truncated:
        raise ProbeError(
            502,
            "probe_invalid_response",
            "probe response was truncated by the BFF body limit; refusing to use a "
            "partial body as a successful response",
        )
    if "json" not in content_type.lower():
        return {"raw": text[:4096]}
    try:
        return json.loads(text)
    except (json.JSONDecodeError, ValueError) as exc:
        raise ProbeError(
            502,
            "probe_invalid_response",
            f"probe declared a JSON content-type but the body is not valid JSON: {exc}",
        ) from exc


class ProbeClient:
    def __init__(
        self,
        base_url: str,
        timeout_s: float = 3.0,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
        max_connections: int = 8,
        max_concurrency: int = DEFAULT_MAX_CONCURRENCY,
        max_body: int = DEFAULT_MAX_BODY,
        token: str = "",
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._timeout = httpx.Timeout(timeout_s, connect=min(timeout_s, 1.0))
        self._max_body = max(1024, max_body)
        self._semaphore = asyncio.Semaphore(max(1, max_concurrency))
        headers = {"Accept": "application/json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        self._client = httpx.AsyncClient(
            base_url=self._base_url,
            timeout=self._timeout,
            transport=transport,
            limits=httpx.Limits(
                max_connections=max(1, max_connections),
                max_keepalive_connections=4,
            ),
            headers=headers,
        )

    @property
    def base_url(self) -> str:
        return self._base_url

    async def aclose(self) -> None:
        await self._client.aclose()

    async def call(
        self,
        method: str,
        path: str,
        *,
        params: Mapping[str, Any] | None = None,
        json_body: Any = None,
    ) -> ProbeResult:
        upper = method.upper()
        if not registered_path(upper, path):
            raise ValueError(f"unregistered probe path: {upper} {path}")
        request = self._client.build_request(
            upper,
            path,
            params=dict(params) if params else None,
            json=json_body,
        )
        try:
            async with self._semaphore:
                response = await self._client.send(request, stream=True)
                try:
                    status = response.status_code
                    content_type = response.headers.get("content-type", "")
                    raw, truncated = await self._read_limited(response)
                finally:
                    await response.aclose()
        except httpx.TimeoutException as exc:
            raise ProbeError(504, "probe_timeout", "probe API timed out") from exc
        except httpx.HTTPError as exc:
            raise ProbeError(502, "probe_unreachable", "probe API is unreachable") from exc
        return ProbeResult(status=status, body=_decode(content_type, raw, truncated))

    async def _read_limited(self, response: httpx.Response) -> tuple[bytes, bool]:
        """按上限读取响应体，防止上游超大/流式响应把 BFF 内存吃穿。"""

        chunks: list[bytes] = []
        total = 0
        async for chunk in response.aiter_bytes():
            if not chunk:
                continue
            remaining = self._max_body - total
            if remaining <= 0:
                return b"".join(chunks), True
            if len(chunk) > remaining:
                chunks.append(chunk[:remaining])
                return b"".join(chunks), True
            chunks.append(chunk)
            total += len(chunk)
        return b"".join(chunks), False

    async def health(self) -> ProbeResult:
        return await self.call("GET", "/api/v1/health")

    async def engines(self) -> ProbeResult:
        return await self.call("GET", "/api/v1/engines")

    async def stats(self) -> ProbeResult:
        return await self.call("GET", "/api/v1/stats")

    async def config_effective(self) -> ProbeResult:
        return await self.call("GET", "/api/v1/config/effective")

    async def zeek_check(self) -> ProbeResult:
        return await self.call("POST", "/api/v1/engines/zeek/check")
