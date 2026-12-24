"""认证：登录、登出、会话查询、一次性 bootstrap、CSRF。"""

from __future__ import annotations

import math
import time
from dataclasses import dataclass
from typing import Any

from fastapi import APIRouter, Depends, Request, Response
from pydantic import BaseModel, Field

from manger import PHASE
from manger.errors import ApiError
from manger.routes.deps import (
    AppState,
    client_ip,
    get_state,
    lookup_session,
    require_csrf,
)
from manger.security import (
    hash_password,
    new_token,
    token_fingerprint,
    tokens_equal,
    verify_password,
)
from manger.store import SessionRow

router = APIRouter(prefix="/api/ui/v1/auth", tags=["auth"])

MAX_PASSWORD_BYTES = 4096


class LoginBody(BaseModel):
    password: str = Field(min_length=1, max_length=MAX_PASSWORD_BYTES)


class BootstrapBody(BaseModel):
    token: str = Field(min_length=1, max_length=256)
    password: str = Field(min_length=1, max_length=MAX_PASSWORD_BYTES)


@dataclass(frozen=True, slots=True)
class IssuedSession:
    token: str
    row: SessionRow


def issue_session(state: AppState, ip: str) -> IssuedSession:
    now = int(time.time())
    token = new_token(32)
    row = SessionRow(
        token_hash=token_fingerprint(token),
        csrf_token=new_token(24),
        created_at=now,
        expires_at=now + state.settings.session_ttl_s,
        client_ip=ip,
    )
    state.store.create_session(row)
    state.store.purge_expired(now)
    return IssuedSession(token=token, row=row)


def set_session_cookie(response: Response, state: AppState, token: str) -> None:
    response.set_cookie(
        key=state.settings.cookie_name,
        value=token,
        max_age=state.settings.session_ttl_s,
        httponly=True,
        samesite="strict",
        secure=state.settings.cookie_secure,
        path="/",
    )


def session_payload(state: AppState, row: SessionRow) -> dict[str, Any]:
    return {
        "authenticated": True,
        "username": state.settings.admin_username,
        "csrf_token": row.csrf_token,
        "expires_at": row.expires_at,
        "phase": PHASE,
    }


def _retry_after_seconds(state: AppState, key: str) -> int:
    remaining = state.throttle.state(key).blocked_for_s
    return max(1, math.ceil(remaining))


def _raise_too_many(state: AppState, key: str) -> None:
    retry_after = _retry_after_seconds(state, key)
    raise ApiError(
        429,
        "too_many_attempts",
        f"too many failed login attempts; retry in {retry_after}s",
        headers={"Retry-After": str(retry_after)},
    )


@router.post("/login")
async def login(request: Request, response: Response, body: LoginBody) -> dict[str, Any]:
    state = get_state(request)
    ip = client_ip(request)
    key = f"login:{ip}"
    if state.throttle.state(key).blocked_for_s > 0:
        _raise_too_many(state, key)

    encoded = state.store.password_hash()
    if encoded is None:
        raise ApiError(409, "not_initialized", "admin password is not set; use /auth/bootstrap")

    if not verify_password(body.password, encoded):
        state.throttle.record_failure(key)
        if state.throttle.state(key).blocked_for_s > 0:
            _raise_too_many(state, key)
        raise ApiError(401, "unauthenticated", "invalid password")

    state.throttle.reset(key)
    issued = issue_session(state, ip)
    set_session_cookie(response, state, issued.token)
    return session_payload(state, issued.row)


@router.post("/bootstrap")
async def bootstrap(request: Request, response: Response, body: BootstrapBody) -> dict[str, Any]:
    state = get_state(request)
    if state.store.password_hash() is not None:
        raise ApiError(409, "already_initialized", "admin password is already set")

    expected = state.bootstrap_token
    if expected is None or not tokens_equal(body.token, expected):
        raise ApiError(401, "bootstrap_invalid", "invalid bootstrap token")
    if len(body.password) < state.settings.min_password_len:
        raise ApiError(
            400,
            "weak_password",
            f"password must be at least {state.settings.min_password_len} characters",
        )

    state.store.set_password_hash(hash_password(body.password))
    state.bootstrap_token = None
    issued = issue_session(state, client_ip(request))
    set_session_cookie(response, state, issued.token)
    return session_payload(state, issued.row)


@router.post("/logout")
async def logout(
    request: Request,
    response: Response,
    session: SessionRow = Depends(require_csrf),
) -> dict[str, Any]:
    state = get_state(request)
    state.store.delete_session(session.token_hash)
    response.delete_cookie(key=state.settings.cookie_name, path="/")
    return {"authenticated": False, "username": None, "csrf_token": None, "expires_at": None}


@router.get("/session")
async def session_info(request: Request) -> dict[str, Any]:
    state = get_state(request)
    row = lookup_session(request, state)
    if row is None:
        return {
            "authenticated": False,
            "username": None,
            "csrf_token": None,
            "expires_at": None,
            "phase": PHASE,
        }
    return session_payload(state, row)
