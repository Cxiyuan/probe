"""应用状态与依赖：会话、CSRF。

依赖注入按 request 取状态，测试可注入独立 store/probe。
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, cast

from fastapi import Depends, Request

from manger.errors import ApiError
from manger.probe_client import ProbeClient
from manger.sampler import StatsSampler
from manger.security import AttemptThrottle, token_fingerprint, tokens_equal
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
    bootstrap_token: str | None = None
    metadata: dict[str, str] = field(default_factory=dict)


def state_of(app: Any) -> AppState:
    """从 FastAPI 实例取状态；用 getattr 读，避免依赖 State 的动态属性类型推导。"""

    return cast(AppState, getattr(app.state, "manger"))


def get_state(request: Request) -> AppState:
    return state_of(request.app)


def client_ip(request: Request) -> str:
    client = request.client
    return client.host if client is not None else ""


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


async def require_csrf(
    request: Request,
    session: SessionRow = Depends(require_session),
) -> SessionRow:
    provided = request.headers.get(CSRF_HEADER, "")
    if not provided or not tokens_equal(provided, session.csrf_token):
        raise ApiError(403, "csrf_invalid", f"missing or invalid {CSRF_HEADER} header")
    return session
