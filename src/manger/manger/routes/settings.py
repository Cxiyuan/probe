"""设置页后端：只读运行参数 + 能力矩阵 + 管理口令修改。

P0 只开放「改自己的口令」；配置编辑/应用/重启经由 root helper（v2）执行，
BFF 不持 root；helper 不在线时对应端点返回 503，UI 按错误码提示。
用 capabilities 显式告知 UI 依赖什么，避免设置页出现点了没反应的按钮。
"""

from __future__ import annotations

import time
from typing import Any

from fastapi import APIRouter, Depends, Request, Response
from pydantic import BaseModel, Field

from manger import CONTRACT, PHASE, __version__
from manger.errors import ApiError
from manger.routes.auth import issue_session, session_payload, set_session_cookie
from manger.routes.deps import (
    client_ip,
    get_state,
    hash_password_guarded,
    raise_too_many,
    record_failure,
    require_csrf,
    reset_failure,
    verify_password_guarded,
)
from manger.schemas import ChangePasswordResponse, SettingsResponse

router = APIRouter(
    prefix="/api/ui/v1",
    tags=["settings"],
    dependencies=[Depends(require_csrf)],
)

MAX_PASSWORD_BYTES = 4096

# 能力矩阵：UI 用它渲染「已开放 / 待开放 + 依赖什么」，不要在前端硬编码。
CAPABILITIES: tuple[dict[str, Any], ...] = (
    {
        "id": "change_password",
        "available": True,
        "path": "/api/ui/v1/settings/password",
        "requires": None,
    },
    {
        "id": "view_config",
        "available": True,
        "path": "/api/ui/v1/config",
        "requires": None,
    },
    {
        "id": "edit_config",
        "available": True,
        "path": "/api/ui/v1/config/draft",
        "requires": None,
    },
    {
        "id": "apply_config",
        "available": True,
        "path": "/api/ui/v1/config/apply",
        "requires": None,
    },
    {
        "id": "restart_probe",
        "available": True,
        "path": "/api/ui/v1/system/restart",
        "requires": None,
    },
    {
        "id": "engine_check",
        "available": True,
        "path": "/api/ui/v1/engines/zeek/check",
        "requires": None,
    },
    {
        # 日志页可接“实时尾随”：SSE 长连接，鉴权与过滤口径同 GET /logs。
        "id": "logs_stream",
        "available": True,
        "path": "/api/ui/v1/logs/stream",
        "requires": None,
    },
    {
        # 审计查询（T-43）：BFF 只记自己的写操作，helper 侧审计仍在 journald。
        "id": "audit",
        "available": True,
        "path": "/api/ui/v1/audit",
        "requires": None,
    },
    {
        # 版本清单（T-41 的 BFF 侧）：BFF/probe/helper 三方版本，任一侧不可用也 200。
        "id": "version",
        "available": True,
        "path": "/api/ui/v1/version",
        "requires": None,
    },
    {
        # 升级动作要等 T-41 的 release artifact 流程与 helper upgrade.probe 开关落地。
        "id": "upgrade",
        "available": False,
        "path": None,
        "requires": "release artifacts + helper upgrade.probe (T-41)",
    },
    {
        "id": "pcap_diagnostics",
        "available": False,
        "path": None,
        "requires": "probe limited capture session (P2)",
    },
)


class PasswordChangeBody(BaseModel):
    current_password: str = Field(min_length=1, max_length=MAX_PASSWORD_BYTES)
    new_password: str = Field(min_length=1, max_length=MAX_PASSWORD_BYTES)


@router.get("/settings", response_model=SettingsResponse)
async def read_settings(request: Request) -> dict[str, Any]:
    state = get_state(request)
    settings = state.settings
    return {
        "generated_at_ms": int(time.time() * 1000),
        "bff": {
            "version": __version__,
            "phase": PHASE,
            "contract": CONTRACT,
            "uptime_s": round(max(0.0, time.time() - state.started_at), 3),
            "host": settings.host,
            "port": settings.port,
            "db_path": settings.db_path,
        },
        "probe": {
            "base_url": settings.probe_url,
            "unit": settings.probe_unit,
            "api_scope": "loopback-only",
            "probe_auth": "bearer" if settings.probe_token else "none",
        },
        "security": {
            "admin_username": settings.admin_username,
            "cookie_name": settings.cookie_name,
            "cookie_secure": settings.cookie_secure,
            "session_ttl_s": settings.session_ttl_s,
            "min_password_len": settings.min_password_len,
            "password_initialized": state.store.password_hash() is not None,
            "active_sessions": state.store.count_sessions(),
        },
        "sampler": {
            "enabled": settings.enable_sampler,
            "interval_s": settings.sample_interval_s,
            "retention_s": settings.sample_retention_s,
            "persist_retention_s": settings.sample_persist_retention_s,
            "samples": len(state.sampler.snapshot()),
            "persisted_samples": state.store.count_samples(),
            "persist_errors": state.sampler.persist_errors,
        },
        "logs": {
            "source": "journald",
            "unit": settings.probe_unit,
            "limit_max": settings.log_limit_max,
            "query_max_len": 128,
            # SSE 名额：stream_max 是配置上限，active_streams 是当前占用（观测值）。
            "stream_max": settings.log_stream_max,
            "active_streams": state.log_streams_active,
        },
        "capabilities": [dict(item) for item in CAPABILITIES],
    }


@router.post("/settings/password", response_model=ChangePasswordResponse)
async def change_password(
    request: Request,
    response: Response,
    body: PasswordChangeBody,
) -> dict[str, Any]:
    state = get_state(request)
    ip = client_ip(request)
    key = f"password:{ip}"
    if state.throttle.state(key).blocked_for_s > 0:
        raise_too_many(state, key)

    encoded = state.store.password_hash()
    if encoded is None:
        raise ApiError(409, "not_initialized", "admin password is not set")

    if not await verify_password_guarded(state, body.current_password, encoded):
        # 改口令不要求已登录口令验证以外的凭证，所以要跟登录共用滑窗限速。
        record_failure(state, key)
        raise ApiError(400, "invalid_password", "current password is incorrect")
    reset_failure(state, key)
    if len(body.new_password) < state.settings.min_password_len:
        raise ApiError(
            400,
            "weak_password",
            f"password must be at least {state.settings.min_password_len} characters",
        )
    if body.new_password == body.current_password:
        raise ApiError(
            400, "invalid_argument", "new password must differ from the current one"
        )

    # 改口令等于凭据轮换：换 hash 与作废旧会话在**同一个事务**里完成（QA P1）。
    # 以前两步各自提交，第二步失败就会留下「口令已换、旧会话仍可用」的半成品。
    # 失败时异常向上抛（500 internal_error），库里的旧口令与旧会话原封不动，
    # 不宣称成功也不下发新会话。
    revoked = state.store.rotate_password(
        await hash_password_guarded(state, body.new_password)
    )
    issued = issue_session(state, client_ip(request))
    set_session_cookie(response, state, issued.token)
    payload = session_payload(state, issued.row)
    payload["sessions_revoked"] = revoked
    return payload
