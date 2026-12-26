"""系统信息与自检。

只读：/proc/<pid>/stat、``systemctl show`` 与三方版本清单。任何一环缺失只降级，不 5xx。
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Mapping
from typing import Any

from fastapi import APIRouter, Depends, Request

from manger import CONTRACT, PHASE, SERVICE_NAME, __version__
from manger.helper_client import (
    HelperError,
    HelperProtocolError,
    HelperRequestTooLarge,
    HelperTimeout,
    HelperUnavailable,
)
from manger.routes.deps import AppState, get_state, require_csrf
from manger.schemas import HealthzResponse, SystemState, VersionResponse
from manger.sysinfo import collect_system_state
from manger.upstream import safe_get

# 免鉴权：给 systemd / 反代做健康检查用，不泄漏任何状态。
public_router = APIRouter(prefix="/api/ui/v1", tags=["system"])

router = APIRouter(
    prefix="/api/ui/v1",
    tags=["system"],
    dependencies=[Depends(require_csrf)],
)


@public_router.get("/healthz", response_model=HealthzResponse)
async def healthz() -> dict[str, Any]:
    return {
        "status": "ok",
        "service": SERVICE_NAME,
        "version": __version__,
        "phase": PHASE,
        "contract": CONTRACT,
    }


@router.get("/system", response_model=SystemState)
async def system_info(request: Request) -> dict[str, Any]:
    state = get_state(request)
    system_state, health = await asyncio.gather(
        asyncio.to_thread(collect_system_state, state.settings.probe_unit),
        safe_get(state.probe, "/api/v1/health"),
    )
    probe_health = health["data"] if health["available"] else None
    return {
        "generated_at_ms": int(time.time() * 1000),
        "bff": {
            "version": __version__,
            "phase": PHASE,
            "contract": CONTRACT,
            "uptime_s": round(max(0.0, time.time() - state.started_at), 3),
            "probe_url": state.settings.probe_url,
        },
        "unit": system_state["unit"],
        "process": system_state["process"],
        "degraded": system_state["degraded"],
        "probe": {
            "available": health["available"],
            "version": probe_health.get("version") if probe_health else None,
            "contract": probe_health.get("contract") if probe_health else None,
            "uptime_ms": probe_health.get("uptime_ms") if probe_health else None,
            "error": health["error"],
        },
    }


def _error_payload(raw: Any, *, code: str, message: str) -> dict[str, str]:
    """错误封套只保留 ``code``/``message``。

    ``safe_get`` 的上游错误还会带 ``upstream_status``；版本契约里固定是两字段，
    不把上游细节混进版本页。
    """

    if isinstance(raw, Mapping):
        raw_code = raw.get("code")
        raw_message = raw.get("message")
        if isinstance(raw_code, str) and isinstance(raw_message, str):
            return {"code": raw_code, "message": raw_message}
    return {"code": code, "message": message}


def _probe_version(health: Mapping[str, Any]) -> dict[str, Any]:
    """``safe_get('/api/v1/health')`` → 版本段的 probe 视图（不可达也不抛）。"""

    data = health.get("data")
    if not isinstance(data, Mapping):
        return {
            "reachable": False,
            "version": None,
            "contract": None,
            "error": _error_payload(
                health.get("error"),
                code="probe_unreachable",
                message="probe health is not available",
            ),
        }
    version = data.get("version")
    contract = data.get("contract")
    return {
        "reachable": True,
        "version": version if isinstance(version, str) else None,
        "contract": contract if isinstance(contract, str) else None,
        "error": None,
    }


def _helper_down(code: str, message: str) -> dict[str, Any]:
    """helper 版本段不可用时的收敛形态（字段全在、值为 null）。"""

    return {
        "available": False,
        "version": None,
        "probe_version": None,
        "upgrade_enabled": None,
        "error": {"code": code, "message": message},
    }


async def _helper_version(state: AppState) -> dict[str, Any]:
    """调 helper 的 ``version`` 动作；连不上/超时/非法帧/helper 报错都降级。

    helper 不可用是**版本页的正常离线态**，不是 503：这里把全部已知异常收敛成
    ``available=false`` + ``error``，交给路由保持 200。
    """

    try:
        result = await state.helper.version()
    except HelperUnavailable as exc:
        return _helper_down(
            "helper_unavailable", f"privileged helper is not available: {exc}"
        )
    except HelperTimeout as exc:
        return _helper_down("helper_timeout", str(exc))
    except HelperRequestTooLarge as exc:
        return _helper_down("helper_error", f"invalid helper request frame: {exc}")
    except HelperProtocolError as exc:
        return _helper_down("helper_error", f"invalid helper response: {exc}")
    except HelperError as exc:
        return _helper_down(exc.code, exc.message)

    helper_version = result.get("helper_version")
    if not isinstance(helper_version, str) or not helper_version:
        # helper 回了 ok=true 却没有版本：这是协议形状问题，不能自己编一个版本号。
        return _helper_down("helper_error", "helper version response has no helper_version")
    probe_version = result.get("probe_version")
    upgrade_enabled = result.get("upgrade_enabled")
    return {
        "available": True,
        "version": helper_version,
        # `probe --version` 失败时 helper 仍成功，只是 probe_version=null。
        "probe_version": probe_version if isinstance(probe_version, str) else None,
        "upgrade_enabled": upgrade_enabled if isinstance(upgrade_enabled, bool) else None,
        "error": None,
    }


@router.get("/version", response_model=VersionResponse)
async def version_info(request: Request) -> dict[str, Any]:
    """BFF/probe/helper 三方版本清单（会话必需，GET 免 CSRF）。

    probe（``/api/v1/health``）与 helper（``version`` 动作）并行取；**任何一方失败都
    仍是 200**：probe 不可达 → ``probe.reachable=false``，helper 不可用 →
    ``helper.available=false``，各自带 ``error.code/message``。版本页不能因为对端掉线
    而整页 5xx。connector 的版本 probe/helper 都还没暴露，固定 null + reason。
    """

    state = get_state(request)
    health, helper = await asyncio.gather(
        safe_get(state.probe, "/api/v1/health"),
        _helper_version(state),
    )
    return {
        "bff": {"version": __version__, "phase": PHASE, "contract": CONTRACT},
        "probe": _probe_version(health),
        "helper": helper,
        "connector": {
            "version": None,
            "reason": "not exposed by probe/helper yet",
        },
    }
