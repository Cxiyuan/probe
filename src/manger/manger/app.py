"""FastAPI 应用装配：lifespan、Host 头守卫、错误封套、路由挂载。"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import sys
import time
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, Response
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from manger import SERVICE_NAME, __version__
from manger.errors import ApiError, error_body, error_response
from manger.helper_client import HelperClient
from manger.probe_client import ProbeClient
from manger.routes import auth as auth_routes
from manger.routes import config as config_routes
from manger.routes import logs as logs_routes
from manger.routes import overview as overview_routes
from manger.routes import rules as rules_routes
from manger.routes import settings as settings_routes
from manger.routes import system as system_routes
from manger.routes.deps import AppState, state_of
from manger.sampler import StatsSampler
from manger.security import AttemptThrottle, hash_password, new_token
from manger.settings import ConfigError, Settings, host_header_allowed, origin_allowed
from manger.static_ui import install_ui_static
from manger.store import StateStore

BOOTSTRAP_ENV = "MANGER_ADMIN_PASSWORD"
OPENAPI_URL = "/api/ui/v1/openapi.json"
UNSAFE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})

logger = logging.getLogger("manger")


def provision_password(state: AppState) -> None:
    """首次启动的口令来源：env 优先，否则生成一次性 bootstrap token。"""

    if state.store.password_hash() is not None:
        state.bootstrap_token = None
        if os.environ.get(BOOTSTRAP_ENV, "").strip():
            # 库里已有口令时环境变量不生效，运维以为在轮换口令而实际没有。
            logger.warning(
                "%s is ignored because a password is already set; "
                "use POST /api/ui/v1/settings/password to rotate it",
                BOOTSTRAP_ENV,
            )
        return

    raw = os.environ.get(BOOTSTRAP_ENV, "")
    if raw.strip():
        if len(raw) < state.settings.min_password_len:
            raise ConfigError(
                f"{BOOTSTRAP_ENV} must be at least {state.settings.min_password_len} characters"
            )
        state.store.set_password_hash(hash_password(raw))
        state.bootstrap_token = None
        return

    token = new_token(24)
    state.bootstrap_token = token
    sys.stderr.write(
        "manger: admin password is not set.\n"
        f"manger: POST {OPENAPI_URL.replace('openapi.json', 'auth/bootstrap')} "
        f'with {{"token": "{token}", "password": "<new password>"}}\n'
    )
    sys.stderr.flush()


def request_has_body(headers: Mapping[str, str]) -> bool:
    """写请求是否可能带正文（JSON 门的判定依据）。

    只看 ``Content-Length`` 会被 ``Transfer-Encoding: chunked`` 绕过：chunked 的
    写请求没有 ``Content-Length``，但 uvicorn 会按 chunk 一直读到结束，正文照样能
    解析。所以 ``Transfer-Encoding`` 含 ``chunked`` 也当「有正文」，同样必须
    ``Content-Type: application/json``。

    这里故意做保守判定：声明了 chunked 但一个 chunk 都没发的空请求同样要求
    JSON 头（fail-closed），不靠真实帧长度做二次猜测。
    """

    length = headers.get("content-length", "").strip()
    if length not in {"", "0"}:
        return True
    return "chunked" in headers.get("transfer-encoding", "").lower()


def run_maintenance(state: AppState) -> None:
    """一次性维护：过期会话、超保留期采样、过期登录失败记录。"""

    now_s = int(time.time())
    state.store.purge_expired(now_s)
    state.store.purge_samples(
        now_s * 1000 - state.settings.sample_persist_retention_s * 1000
    )
    state.store.purge_login_failures(time.time() - state.throttle.window_s)
    state.throttle.sweep()


async def maintenance_loop(state: AppState, interval_s: float = 60.0) -> None:
    while True:
        await asyncio.sleep(interval_s)
        try:
            await asyncio.to_thread(run_maintenance, state)
        except asyncio.CancelledError:
            raise
        except Exception:  # 维护失败不能把进程带下水
            logger.exception("maintenance pass failed")


@asynccontextmanager
async def _lifespan(app: FastAPI) -> AsyncIterator[None]:
    state = state_of(app)
    state.store.initialize()
    now_s = int(time.time())
    state.store.purge_expired(now_s)
    # 登录失败计数重启后不清零：只恢复仍在滑窗内的记录。
    state.throttle.load(
        state.store.login_failures(time.time() - state.throttle.window_s)
    )
    provision_password(state)

    sampler_task: asyncio.Task[None] | None = None
    if state.settings.enable_sampler:
        sampler_task = asyncio.create_task(
            state.sampler.run(), name="manger-stats-sampler"
        )
    maintenance_task = asyncio.create_task(
        maintenance_loop(state), name="manger-maintenance"
    )
    try:
        yield
    finally:
        if sampler_task is not None:
            state.sampler.request_stop()
            with contextlib.suppress(TimeoutError, asyncio.CancelledError):
                await asyncio.wait_for(sampler_task, timeout=5)
            if not sampler_task.done():
                sampler_task.cancel()
        maintenance_task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await maintenance_task
        await state.probe.aclose()


def create_app(
    settings: Settings | None = None,
    *,
    probe: ProbeClient | None = None,
    store: StateStore | None = None,
    throttle: AttemptThrottle | None = None,
) -> FastAPI:
    resolved = settings if settings is not None else Settings.from_env()
    resolved.validate()

    probe_client = probe if probe is not None else ProbeClient(
        resolved.probe_url,
        timeout_s=resolved.probe_timeout_s,
        max_concurrency=resolved.probe_max_concurrency,
        max_body=resolved.max_upstream_body,
        token=resolved.probe_token,
    )
    if store is None:
        store = StateStore(resolved.db_path)

    app = FastAPI(
        title=f"{SERVICE_NAME} management backend",
        version=__version__,
        description=(
            "与 probe 同机部署的本机管理后台（BFF）。"
            "只服务本机单探针，不提供多探针平台能力。"
        ),
        lifespan=_lifespan,
        docs_url=None,
        redoc_url=None,
        openapi_url=OPENAPI_URL,
    )

    app.state.manger = AppState(  # type: ignore
        settings=resolved,
        store=store,
        probe=probe_client,
        sampler=StatsSampler(
            probe_client,
            interval_s=resolved.sample_interval_s,
            retention_s=resolved.sample_retention_s,
            persist_retention_s=resolved.sample_persist_retention_s,
            store=store,
        ),
        throttle=throttle if throttle is not None else AttemptThrottle(),
        started_at=time.time(),
        helper=HelperClient(
            resolved.helper_socket,
            timeout_s=resolved.helper_timeout_s,
        ),
        # 名额在应用装配时按配置一次性创建：路由只拿不建，避免每个请求各自一份上限。
        log_stream_semaphore=asyncio.Semaphore(resolved.log_stream_max),
    )

    @app.middleware("http")
    async def request_guard(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        if not host_header_allowed(request.headers.get("host", ""), resolved.allowed_hosts):
            return error_response(
                400, "host_not_allowed", "Host header must be a loopback hostname"
            )
        if request.method in UNSAFE_METHODS:
            origin = request.headers.get("origin")
            if origin is not None and not origin_allowed(origin, resolved.allowed_hosts):
                return error_response(
                    403, "origin_not_allowed", "cross-origin writes are not allowed"
                )
            if request_has_body(request.headers):
                media = request.headers.get("content-type", "").split(";", 1)[0]
                if media.strip().lower() != "application/json":
                    return error_response(
                        415,
                        "unsupported_media_type",
                        "request body must be application/json",
                    )
        return await call_next(request)

    @app.exception_handler(ApiError)
    async def api_error_handler(request: Request, exc: ApiError) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content=error_body(exc.code, exc.message, exc.detail),
            headers=exc.headers,
        )

    @app.exception_handler(RequestValidationError)
    async def validation_error_handler(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        return error_response(
            400,
            "invalid_argument",
            "request validation failed",
            detail=jsonable_encoder(exc.errors()),
        )

    @app.exception_handler(StarletteHTTPException)
    async def http_error_handler(
        request: Request, exc: StarletteHTTPException
    ) -> JSONResponse:
        code = {404: "not_found", 405: "method_not_allowed"}.get(
            exc.status_code, "http_error"
        )
        return error_response(
            exc.status_code,
            code,
            str(exc.detail),
            headers=dict(exc.headers) if exc.headers else None,
        )

    @app.exception_handler(Exception)
    async def unhandled_error_handler(request: Request, exc: Exception) -> JSONResponse:
        # 未预期异常也必须走统一封套，不能让前端收到 PlainText 500。
        logger.exception("unhandled error on %s %s", request.method, request.url.path)
        return error_response(500, "internal_error", "internal server error")

    app.include_router(system_routes.public_router)
    app.include_router(auth_routes.router)
    app.include_router(overview_routes.router)
    app.include_router(config_routes.router)
    app.include_router(rules_routes.router)
    app.include_router(logs_routes.router)
    app.include_router(settings_routes.router)
    app.include_router(system_routes.router)

    # 静态托管必须挂在最后：先匹配 API 路由，剩余路径才交给 SPA。
    # MANGER_UI_DIR 为空时这里什么都不注册，现有行为完全不变。
    install_ui_static(app, resolved.ui_dir)

    return app


__all__ = [
    "create_app",
    "maintenance_loop",
    "provision_password",
    "request_has_body",
    "run_maintenance",
]
