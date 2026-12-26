"""FastAPI 应用装配：lifespan、Host 头守卫、错误封套、路由挂载。"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import re
import sqlite3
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
from manger.routes import audit as audit_routes
from manger.routes import auth as auth_routes
from manger.routes import config as config_routes
from manger.routes import logs as logs_routes
from manger.routes import overview as overview_routes
from manger.routes import rules as rules_routes
from manger.routes import settings as settings_routes
from manger.routes import system as system_routes
from manger.routes.deps import AppState, client_ip, lookup_session, state_of
from manger.sampler import StatsSampler
from manger.security import AttemptThrottle, hash_password, new_token
from manger.settings import ConfigError, Settings, host_header_allowed, origin_allowed
from manger.static_ui import install_ui_static
from manger.store import AUDIT_RETENTION_S, StateStore

BOOTSTRAP_ENV = "MANGER_ADMIN_PASSWORD"
OPENAPI_URL = "/api/ui/v1/openapi.json"
UNSAFE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})

# 审计（T-43）：无会话时的 actor。不记请求体/凭据，只记元数据。
ANONYMOUS_ACTOR = "anonymous"
# 这两个动作在本请求里才建立会话（请求头的 Cookie 还是旧的），成功后 actor 按管理员记。
AUDIT_LOGIN_ACTIONS = frozenset({"auth.login", "auth.bootstrap"})

# 固定写路径（method + path 全等）→ 规范化动作名。未命中的路径**不审计**
# （见 ``audit_action``）。带 id/sha 的动态族见下面的 ``AUDIT_RULES_ITEM`` /
# ``AUDIT_CONFIG_ROLLBACK``：只做受限正则整段匹配，不做前缀猜测。
AUDIT_ACTIONS: dict[tuple[str, str], str] = {
    ("POST", "/api/ui/v1/auth/login"): "auth.login",
    ("POST", "/api/ui/v1/auth/bootstrap"): "auth.bootstrap",
    ("POST", "/api/ui/v1/auth/logout"): "auth.logout",
    ("POST", "/api/ui/v1/rules"): "rules.create",
    ("POST", "/api/ui/v1/rules/import"): "rules.import",
    ("POST", "/api/ui/v1/rules/delete"): "rules.delete",
    ("PUT", "/api/ui/v1/config/draft"): "config.draft",
    ("POST", "/api/ui/v1/config/validate"): "config.validate",
    ("POST", "/api/ui/v1/config/apply"): "config.apply",
    ("POST", "/api/ui/v1/system/restart"): "system.restart",
    ("POST", "/api/ui/v1/settings/password"): "settings.password",
    ("POST", "/api/ui/v1/engines/zeek/check"): "engines.check",
}

# 动态族：整段 ``fullmatch`` + 只接受**真实存在**的路径参数形状。
#
# QA P2：以前用 ``[^/]+``，``/rules/foo``（非数字 id）与
# ``/config/revisions/foo/rollback``（非 64 位小写 hex）都会命中并落库——
# 这些请求其实连路由参数校验都过不了（400/404），没有任何真实对象被操作，
# 落库只会把 90 天审计表涨成噪声。所以：
#
# * rule id 只吃 ``[0-9]+``（与路由的 ``rule_id: int`` 对齐）；
# * revision 只吃 ``[0-9a-f]{64}``（与 ``routes/config.py::_REVISION_RE`` 对齐）。
#
# `/rules/7/extra`、`/config/revisions/x`（缺 /rollback）、
# `/config/revisions/x/rollback/extra` 依旧不命中 → 不审计。
AUDIT_RULES_ITEM = re.compile(r"/api/ui/v1/rules/[0-9]+")
AUDIT_CONFIG_ROLLBACK = re.compile(
    r"/api/ui/v1/config/revisions/[0-9a-f]{64}/rollback"
)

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
    """一次性维护：过期会话、超保留期采样、过期登录失败记录、超期审计。"""

    now_s = int(time.time())
    state.store.purge_expired(now_s)
    state.store.purge_samples(
        now_s * 1000 - state.settings.sample_persist_retention_s * 1000
    )
    state.store.purge_login_failures(time.time() - state.throttle.window_s)
    # 审计保留期固定 90 天（AUDIT_RETENTION_S），不做成配置项。
    state.store.purge_audit(now_s * 1000 - AUDIT_RETENTION_S * 1000)
    state.throttle.sweep()


def audit_action(method: str, path: str) -> str | None:
    """把写请求映射成已登记的规范化动作名；未登记的路径回 ``None``（不落库）。

    只记**已登记**的写路径，不给未知路径兜底成 ``http.<method>``：任何本机进程都能
    对不存在的路径发写请求（404/415/403 都有），若一并落库就能把 90 天审计表灌满，
    把真正的操作记录淹掉。登记口径：

    - 固定路径：``AUDIT_ACTIONS`` 里 method + path 全等；
    - 动态族：``PUT|DELETE /rules/<数字 id>``、
      ``POST /config/revisions/<64 位小写 hex>/rollback``，用受限正则 ``fullmatch``
      整段匹配（不做 ``startswith`` 前缀猜测）。

    其它一律 ``None``：`PUT /rules/7/extra`、`PUT /rules/foo`、
    `POST /config/revisions/x`（缺 ``/rollback``）、`POST /config/revisions/foo/rollback`、
    ``/config/revisions/x/rollback/extra`` 都不算已登记（参数形状与真实路由不一致，
    这些请求根本没有可审计的对象）。
    """

    known = AUDIT_ACTIONS.get((method, path))
    if known is not None:
        return known
    if AUDIT_RULES_ITEM.fullmatch(path):
        if method == "PUT":
            return "rules.update"
        if method == "DELETE":
            return "rules.delete"
    if method == "POST" and AUDIT_CONFIG_ROLLBACK.fullmatch(path):
        return "config.rollback"
    return None


def audit_result(status: int) -> str:
    """结果分类：2xx/3xx ok、401/403 denied、其余 4xx failed、5xx error。"""

    if status < 400:
        return "ok"
    if status in {401, 403}:
        return "denied"
    if status < 500:
        return "failed"
    return "error"


def audit_actor(request: Request, state: AppState) -> str:
    """已登录会话 → 管理员用户名（单管理员）；无会话或库故障 → ``anonymous``。"""

    try:
        row = lookup_session(request, state)
    except sqlite3.Error:
        return ANONYMOUS_ACTOR
    if row is None:
        return ANONYMOUS_ACTOR
    return state.settings.admin_username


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

    @app.middleware("http")
    async def audit_writes(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        """写操作留痕（T-43）：请求照常走，回响应后补一条审计。

        注册在 ``request_guard`` 之后 → 位于其外层，连被 Host/Origin/JSON 门拒绝的写
        请求也留痕（这些拒绝本身就是安全事件）。只留**已登记**的写路径（``audit_action``
        的固定路径表 + 两条受限动态正则）；既无 ``http.<method>`` 兜底，也不按前缀
        放行任意子路径——否则本机进程用 404/415 请求就能灌满审计表。

        硬约束：审计**不得**改变原请求语义。actor 解析与落库都包在兜底里，失败只记
        warning，响应原样返回；未处理异常也先记一条 500/error 再把异常原样抛出。
        不记请求体/Cookie/CSRF/Authorization。
        """

        if request.method not in UNSAFE_METHODS:
            return await call_next(request)

        state = state_of(request.app)
        path = request.url.path  # 不含 query：过滤条件可能带敏感来源信息
        action = audit_action(request.method, path)
        if action is None:
            # 未登记的写路径不审计：否则本机任意进程可用 404/415 灌满 90 天表。
            return await call_next(request)
        # 收窄后的 str 单独存一份：mypy 不会把收窄带进下面的闭包。
        action_name = action
        actor = audit_actor(request, state)

        async def record(status: int, actor_name: str) -> None:
            try:
                await asyncio.to_thread(
                    state.store.append_audit,
                    ts_ms=int(time.time() * 1000),
                    actor=actor_name,
                    method=request.method,
                    path=path,
                    status=status,
                    client_ip=client_ip(request),
                    result=audit_result(status),
                    action=action_name,
                )
            except Exception:  # 审计写失败不能改变原响应/原异常
                logger.warning(
                    "audit write failed for %s %s", request.method, path, exc_info=True
                )

        try:
            response = await call_next(request)
        except Exception:
            # 未处理异常会冒泡到 ServerErrorMiddleware（统一 500 封套）。审计在这里
            # 先落一条 500/error，再**原样**抛出：审计失败绝不替换原始异常。
            await record(500, actor)
            raise
        logged_in_now = action_name in AUDIT_LOGIN_ACTIONS and response.status_code < 400
        if actor == ANONYMOUS_ACTOR and logged_in_now:
            # 登录/bootstrap 成功后本请求才拿到会话：按刚认证成功的管理员记。
            actor = state.settings.admin_username
        await record(response.status_code, actor)
        return response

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
    app.include_router(audit_routes.router)
    app.include_router(system_routes.router)

    # 静态托管必须挂在最后：先匹配 API 路由，剩余路径才交给 SPA。
    # MANGER_UI_DIR 为空时这里什么都不注册，现有行为完全不变。
    install_ui_static(app, resolved.ui_dir)

    return app


__all__ = [
    "audit_action",
    "audit_result",
    "create_app",
    "maintenance_loop",
    "provision_password",
    "request_has_body",
    "run_maintenance",
]
