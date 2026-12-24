"""概览与状态：把 health/engines/stats 聚合成 UI 一次请求就能渲染的结构。

探针不可达时仍然 200，用 ``probe.available=false`` 表达离线态。
"""

from __future__ import annotations

import asyncio
import time
from typing import Any

from fastapi import APIRouter, Depends, Request

from manger import CONTRACT, PHASE, __version__
from manger.errors import ApiError
from manger.routes.deps import get_state, require_session
from manger.sampler import parse_window
from manger.sysinfo import collect_system_state
from manger.upstream import forward, safe_get

router = APIRouter(
    prefix="/api/ui/v1",
    tags=["overview"],
    dependencies=[Depends(require_session)],
)


@router.get("/overview")
async def overview(request: Request) -> dict[str, Any]:
    state = get_state(request)
    health, engines, stats, system_state = await asyncio.gather(
        safe_get(state.probe, "/api/v1/health"),
        safe_get(state.probe, "/api/v1/engines"),
        safe_get(state.probe, "/api/v1/stats"),
        asyncio.to_thread(collect_system_state, state.settings.probe_unit),
    )

    errors = [item["error"] for item in (health, engines, stats) if item["error"] is not None]
    last = state.sampler.last()
    return {
        "generated_at_ms": int(time.time() * 1000),
        "bff": {
            "version": __version__,
            "phase": PHASE,
            "contract": CONTRACT,
            "uptime_s": round(max(0.0, time.time() - state.started_at), 3),
        },
        "probe": {
            "available": not errors,
            "base_url": state.settings.probe_url,
            "unit": state.settings.probe_unit,
            "health": health["data"],
            "engines": engines["data"],
            "stats": stats["data"],
            "error": errors[0] if errors else None,
        },
        "system": system_state,
        "sampler": {
            "interval_s": state.sampler.interval_s,
            "retention_s": state.sampler.retention_s,
            "samples": len(state.sampler.snapshot()),
            "errors": state.sampler.errors,
            "last_ts_ms": last.ts_ms if last is not None else None,
        },
    }


@router.get("/stats")
async def stats(request: Request) -> dict[str, Any]:
    state = get_state(request)
    return await forward(state.probe, "GET", "/api/v1/stats")


@router.get("/engines")
async def engines(request: Request) -> dict[str, Any]:
    state = get_state(request)
    return await forward(state.probe, "GET", "/api/v1/engines")


@router.get("/stats/history")
async def stats_history(request: Request, window: str = "15m") -> dict[str, Any]:
    state = get_state(request)
    try:
        window_s = parse_window(window, retention_s=state.sampler.retention_s)
    except ValueError as exc:
        raise ApiError(400, "invalid_window", str(exc)) from exc
    samples = state.sampler.snapshot(window_s)
    return {
        "window_s": window_s,
        "requested": window,
        "interval_s": state.sampler.interval_s,
        "count": len(samples),
        "samples": [sample.to_dict() for sample in samples],
    }
