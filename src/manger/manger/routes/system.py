"""系统信息与自检。

只读：/proc/<pid>/stat 与 ``systemctl show``。任何一环缺失只降级，不 5xx。
"""

from __future__ import annotations

import asyncio
import time
from typing import Any

from fastapi import APIRouter, Depends, Request

from manger import CONTRACT, PHASE, SERVICE_NAME, __version__
from manger.routes.deps import get_state, require_csrf
from manger.schemas import HealthzResponse, SystemState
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
