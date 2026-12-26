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
from manger.routes.deps import AppState, get_state, require_csrf
from manger.sampler import parse_window
from manger.schemas import HistoryResponse, OverviewResponse
from manger.sysinfo import collect_system_state
from manger.upstream import forward, safe_get

router = APIRouter(
    prefix="/api/ui/v1",
    tags=["overview"],
    dependencies=[Depends(require_csrf)],
)


def _cache_is_fresh(state: AppState, since_ms: int) -> bool:
    """since_ms 之后没有新采样且缓存未超两个采样周期，就可直接回缓存。"""

    if state.overview_cache is None:
        return False
    last = state.sampler.last()
    if last is None or since_ms < last.ts_ms:
        return False
    age_ms = int(time.time() * 1000) - state.overview_cache_ts_ms
    ttl_ms = int(max(1.0, state.sampler.interval_s * 2) * 1000)
    return 0 <= age_ms <= ttl_ms


@router.get("/overview", response_model=OverviewResponse)
async def overview(request: Request, since_ms: int | None = None) -> dict[str, Any]:
    state = get_state(request)
    if since_ms is not None and since_ms < 0:
        raise ApiError(400, "invalid_since", "since_ms must be >= 0")
    if since_ms is not None and _cache_is_fresh(state, since_ms):
        cached = dict(state.overview_cache or {})
        cached["cached"] = True
        return cached

    now_ms = int(time.time() * 1000)
    health, engines, stats, system_state = await asyncio.gather(
        safe_get(state.probe, "/api/v1/health"),
        safe_get(state.probe, "/api/v1/engines"),
        safe_get(state.probe, "/api/v1/stats"),
        asyncio.to_thread(collect_system_state, state.settings.probe_unit),
    )

    errors = [item["error"] for item in (health, engines, stats) if item["error"] is not None]
    last = state.sampler.last()
    payload: dict[str, Any] = {
        "generated_at_ms": now_ms,
        "cached": False,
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
            "persist_retention_s": state.sampler.persist_retention_s,
            "persist_errors": state.sampler.persist_errors,
        },
    }
    state.overview_cache = payload
    state.overview_cache_ts_ms = now_ms
    return payload


@router.get("/stats")
async def stats(request: Request) -> dict[str, Any]:
    state = get_state(request)
    return await forward(state.probe, "GET", "/api/v1/stats")


@router.get("/engines")
async def engines(request: Request) -> dict[str, Any]:
    state = get_state(request)
    return await forward(state.probe, "GET", "/api/v1/engines")


@router.post("/engines/zeek/check")
async def engine_check(request: Request) -> dict[str, Any]:
    """透传 probe 的同步 check_once()；POST 需要 CSRF（路由级已挂载）。"""

    state = get_state(request)
    return await forward(state.probe, "POST", "/api/v1/engines/zeek/check")


@router.get("/stats/history", response_model=HistoryResponse)
async def stats_history(request: Request, window: str = "15m") -> dict[str, Any]:
    state = get_state(request)
    retention = state.sampler.history_retention_s
    try:
        window_s = parse_window(window, retention_s=retention)
    except ValueError as exc:
        raise ApiError(400, "invalid_window", str(exc)) from exc
    samples = await asyncio.to_thread(state.sampler.history, window_s)
    # ``sampled``/``stride`` 必须跟着样本一起返回：否则调用方会把降采样后的子集
    # 当成窗口里的全部样本（QA P1 的「不得无标识丢数据」）。
    return {
        "window_s": window_s,
        "requested": window,
        "retention_s": retention,
        "interval_s": state.sampler.interval_s,
        "source": samples.source,
        "count": len(samples.samples),
        "sampled": samples.sampled,
        "stride": samples.stride,
        "samples": [sample.to_dict() for sample in samples.samples],
    }
