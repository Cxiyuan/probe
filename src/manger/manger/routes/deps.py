"""应用状态与依赖：会话、CSRF。

依赖注入按 request 取状态，测试可注入独立 store/probe。
"""

from __future__ import annotations

import asyncio
import ipaddress
import math
import sqlite3
import time
from dataclasses import dataclass, field
from typing import Any, cast

from fastapi import Depends, Request

from manger.errors import ApiError
from manger.helper_client import HelperClient
from manger.probe_client import ProbeClient
from manger.sampler import StatsSampler
from manger.security import (
    AttemptThrottle,
    hash_password,
    token_fingerprint,
    tokens_equal,
    verify_password,
)
from manger.settings import Settings
from manger.store import SessionRow, StateStore

CSRF_HEADER = "X-CSRF-Token"


@dataclass(slots=True)
class AppState:
    settings: Settings
    store: StateStore
    probe: ProbeClient
    sampler: StatsSampler
    throttle: AttemptThrottle
    started_at: float
    helper: HelperClient
    # SSE 日志流的全局名额（按 Settings.log_stream_max 在 create_app 里创建）：
    # 名额用尽时新连接直接 429，不再起新的 journalctl --follow。
    log_stream_semaphore: asyncio.Semaphore
    # 口令校验是阻塞的 scrypt；整个进程只允许少量并发，避免把 CPU 吃满。
    password_semaphore: asyncio.Semaphore = field(
        default_factory=lambda: asyncio.Semaphore(2)
    )
    # 当前进行中的 SSE 流数：单事件循环内读写，不需要锁，只用于观测（/settings）。
    log_streams_active: int = 0
    bootstrap_token: str | None = None
    metadata: dict[str, str] = field(default_factory=dict)
    overview_cache: dict[str, Any] | None = None
    overview_cache_ts_ms: int = 0


def state_of(app: Any) -> AppState:
    """从 FastAPI 实例取状态；app 为 Any，属性读取不做静态校验，靠 cast 收口。"""

    return cast(AppState, app.state.manger)


def get_state(request: Request) -> AppState:
    return state_of(request.app)


def _normalized_ip(text: str) -> str:
    value = text.strip()
    if value.startswith("[") and "]" in value:
        value = value[1 : value.index("]")]
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return ""


def client_ip(request: Request) -> str:
    state = get_state(request)
    peer = request.client.host if request.client is not None else ""
    if state.settings.trust_proxy:
        forwarded = request.headers.get("x-forwarded-for", "")
        first = forwarded.split(",", 1)[0].strip() if forwarded else ""
        # 只有本机受信代理才会带 XFF；非法值回退到 socket 对端。
        normalized = _normalized_ip(first) if first else ""
        if normalized:
            return normalized
    return peer


async def verify_password_guarded(state: AppState, password: str, encoded: str) -> bool:
    async with state.password_semaphore:
        return await asyncio.to_thread(verify_password, password, encoded)


async def hash_password_guarded(state: AppState, password: str) -> str:
    async with state.password_semaphore:
        return await asyncio.to_thread(hash_password, password)


def retry_after_seconds(state: AppState, key: str) -> int:
    remaining = state.throttle.state(key).blocked_for_s
    return max(1, math.ceil(remaining))


def raise_too_many(state: AppState, key: str) -> None:
    retry_after = retry_after_seconds(state, key)
    raise ApiError(
        429,
        "too_many_attempts",
        f"too many failed attempts; retry in {retry_after}s",
        headers={"Retry-After": str(retry_after)},
    )


def record_failure(state: AppState, key: str) -> None:
    """记一次凭证失败：内存滑窗立即生效，并尽力落库（重启不清零）。"""

    state.throttle.record_failure(key)
    try:
        state.store.record_login_failure(key, time.time())
    except sqlite3.Error:
        # 限速不能因为库故障失效：内存桶已经记上了。
        return


def reset_failure(state: AppState, key: str) -> None:
    """凭证恢复后用：清内存桶和落库记录，避免重启后旧失败又把人锁住。"""

    state.throttle.reset(key)
    try:
        state.store.delete_login_failures(key)
    except sqlite3.Error:
        return


def lookup_session(request: Request, state: AppState) -> SessionRow | None:
    """按 Cookie 取会话；过期即清理，不做任何鉴权判断之外的动作。"""

    token = request.cookies.get(state.settings.cookie_name)
    if not token:
        return None
    row = state.store.get_session(token_fingerprint(token))
    if row is None:
        return None
    now = int(time.time())
    if row.expired(now):
        state.store.delete_session(row.token_hash)
        return None
    return row


async def require_session(request: Request) -> SessionRow:
    row = lookup_session(request, get_state(request))
    if row is None:
        raise ApiError(401, "unauthenticated", "login required")
    return row


SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


async def require_csrf(
    request: Request,
    session: SessionRow = Depends(require_session),
) -> SessionRow:
    """路由级统一挂载：读方法放行，写方法必须带 X-CSRF-Token。

    放在路由 dependencies 里而不是逐个端点手写，避免新增写端点时漏掉校验。
    """

    if request.method in SAFE_METHODS:
        return session
    provided = request.headers.get(CSRF_HEADER, "")
    if not provided or not tokens_equal(provided, session.csrf_token):
        raise ApiError(403, "csrf_invalid", f"missing or invalid {CSRF_HEADER} header")
    return session
