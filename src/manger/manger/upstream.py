"""上游调用封装：把 probe 的两种结果（可用/不可用）统一成两种形态。

- ``safe_get``：给聚合端点用。探针不可达/响应不可信（被截断、坏 JSON）时返回
  ``{"available": False, ...}``，让 UI 渲染离线态，而不是收到 5xx。
- ``forward``：给代理端点用。上游 4xx 的 code/message 原样透传（校验错误必须
  让前端看到 probe 的真实原因），传输失败或响应不可解析才映射成 502/504。

``ProbeError`` 的 code 直接透传成 BFF 错误码，所以 ``probe_invalid_response``（QA P1）
在所有透传端点上与 ``probe_unreachable``/``probe_timeout`` 同地位：客户端能分辨
「probe 不在」和「probe 回了不可信的东西」。
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from manger.errors import ApiError
from manger.probe_client import ProbeClient, ProbeError, ProbeResult


def _upstream_error(result: ProbeResult) -> dict[str, Any]:
    body = result.body if isinstance(result.body, Mapping) else {}
    raw = body.get("error")
    upstream = raw if isinstance(raw, Mapping) else {}
    code = str(upstream.get("code") or "http_error")
    message = str(upstream.get("message") or f"probe returned {result.status}")
    return {"code": code, "message": message, "upstream_status": result.status}


async def safe_get(probe: ProbeClient, path: str) -> dict[str, Any]:
    try:
        result = await probe.call("GET", path)
    except ProbeError as exc:
        return {
            "available": False,
            "data": None,
            "error": {"code": exc.code, "message": exc.message},
        }
    if result.status != 200:
        return {"available": False, "data": None, "error": _upstream_error(result)}
    payload = result.body if isinstance(result.body, Mapping) else {}
    return {"available": True, "data": dict(payload), "error": None}


async def forward(
    probe: ProbeClient,
    method: str,
    path: str,
    *,
    params: Mapping[str, Any] | None = None,
    json_body: Any = None,
) -> dict[str, Any]:
    try:
        result = await probe.call(method, path, params=params, json_body=json_body)
    except ProbeError as exc:
        raise ApiError(exc.status_code, exc.code, exc.message) from exc
    if result.status >= 400:
        error = _upstream_error(result)
        raise ApiError(
            result.status,
            error["code"],
            error["message"],
            detail={"upstream_status": result.status},
        )
    return dict(result.body) if isinstance(result.body, Mapping) else {"data": result.body}
