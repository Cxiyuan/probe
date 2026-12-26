"""统一错误封套。

所有错误响应形如 ``{"error": {"code": "...", "message": "..."}}``，
与 probe 的 ``/api/v1/*`` 错误封套保持一致，便于前端只写一套错误处理。
"""

from __future__ import annotations

from typing import Any

from fastapi.responses import JSONResponse

# 冻结的错误码表（见 TASKS.md T-51）。新增必须同步文档与测试。
ERROR_CODES = frozenset(
    {
        "unauthenticated",
        "csrf_invalid",
        "too_many_attempts",
        "weak_password",
        "bootstrap_invalid",
        "already_initialized",
        "not_initialized",
        "probe_unreachable",
        "probe_timeout",
        # probe 回了 200 但响应体不能当数据：被 BFF 上限截断，或声明 JSON 却解析不出
        # JSON（QA P1）。属于「上游契约破了」，与 4xx 的 probe 语义错误分开。
        "probe_invalid_response",
        "invalid_window",
        "invalid_limit",
        "invalid_since",
        "invalid_import",
        "invalid_argument",
        "invalid_password",
        "logs_unavailable",
        # SSE 并发名额已满：可重试（关掉一个已有的流再来），不是服务故障。
        "too_many_streams",
        # SSE 流到最大生命周期（默认 30min）：服务端主动收流，客户端重连即可续看。
        "stream_expired",
        # 配置写路径（root helper v2）：BFF 只按 code 分支，message 只用于展示。
        "helper_unavailable",
        "helper_timeout",
        "helper_unsupported",
        "helper_error",
        "revision_conflict",
        "config_invalid",
        "draft_not_found",
        "invalid_draft",
        "host_not_allowed",
        "origin_not_allowed",
        "unsupported_media_type",
        "not_found",
        "method_not_allowed",
        "http_error",
        "internal_error",
    }
)


class ApiError(Exception):
    """可安全返回给前端的业务错误。"""

    def __init__(
        self,
        status_code: int,
        code: str,
        message: str,
        *,
        detail: Any = None,
        headers: dict[str, str] | None = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message
        self.detail = detail
        self.headers = headers or {}


def error_body(code: str, message: str, detail: Any = None) -> dict[str, Any]:
    payload: dict[str, Any] = {"code": code, "message": message}
    if detail is not None:
        payload["detail"] = detail
    return {"error": payload}


def error_response(
    status_code: int,
    code: str,
    message: str,
    *,
    detail: Any = None,
    headers: dict[str, str] | None = None,
) -> JSONResponse:
    return JSONResponse(
        status_code=status_code,
        content=error_body(code, message, detail),
        headers=headers,
    )
