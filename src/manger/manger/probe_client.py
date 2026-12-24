"""probe HTTP API 客户端。

只允许登记过的路径；不做通用反向代理，避免把 BFF 变成 open proxy。
传输错误映射：超时 → 504 probe_timeout，连接失败 → 502 probe_unreachable。
上游 4xx 不当成传输错误，交给路由按 probe 语义透传。
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

import httpx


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


def _decode(response: httpx.Response) -> Any:
    content_type = response.headers.get("content-type", "")
    if "json" not in content_type.lower():
        return {"raw": response.text[:4096]}
    try:
        return response.json()
    except (json.JSONDecodeError, ValueError):
        return {"raw": response.text[:4096]}


class ProbeClient:
    def __init__(
        self,
        base_url: str,
        timeout_s: float = 3.0,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
        max_connections: int = 8,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._timeout = httpx.Timeout(timeout_s, connect=min(timeout_s, 1.0))
        self._client = httpx.AsyncClient(
            base_url=self._base_url,
            timeout=self._timeout,
            transport=transport,
            limits=httpx.Limits(
                max_connections=max(1, max_connections),
                max_keepalive_connections=4,
            ),
            headers={"Accept": "application/json"},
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
        if not path.startswith("/api/v1/"):
            raise ValueError(f"unregistered probe path: {path}")
        try:
            response = await self._client.request(
                method,
                path,
                params=dict(params) if params else None,
                json=json_body,
            )
        except httpx.TimeoutException as exc:
            raise ProbeError(504, "probe_timeout", "probe API timed out") from exc
        except httpx.HTTPError as exc:
            raise ProbeError(502, "probe_unreachable", "probe API is unreachable") from exc
        return ProbeResult(status=response.status_code, body=_decode(response))

    async def health(self) -> ProbeResult:
        return await self.call("GET", "/api/v1/health")

    async def engines(self) -> ProbeResult:
        return await self.call("GET", "/api/v1/engines")

    async def stats(self) -> ProbeResult:
        return await self.call("GET", "/api/v1/stats")
