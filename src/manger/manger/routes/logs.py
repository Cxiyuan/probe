"""运行日志：读 journald，只读，失败即明确 503。"""

from __future__ import annotations

import asyncio
from typing import Any

from fastapi import APIRouter, Depends, Request

from manger.errors import ApiError
from manger.journal import JournalUnavailable, level_rank, read_journal, validate_since
from manger.routes.deps import get_state, require_session

router = APIRouter(
    prefix="/api/ui/v1",
    tags=["logs"],
    dependencies=[Depends(require_session)],
)


@router.get("/logs")
async def logs(
    request: Request,
    limit: int = 100,
    level: str | None = None,
    since: str | None = None,
) -> dict[str, Any]:
    state = get_state(request)
    max_limit = state.settings.log_limit_max
    if limit < 1 or limit > max_limit:
        raise ApiError(400, "invalid_limit", f"limit must be within 1..{max_limit}")

    min_rank: int | None = None
    if level is not None:
        rank = level_rank(level)
        if rank is None:
            raise ApiError(400, "invalid_argument", f"unknown log level: {level}")
        min_rank = rank

    if since is not None and not validate_since(since):
        raise ApiError(
            400,
            "invalid_since",
            "since must look like 15m, 2h, 1d, today or 2024-01-01 00:00",
        )

    try:
        entries = await asyncio.to_thread(
            read_journal,
            state.settings.probe_unit,
            limit,
            since=since,
            min_rank=min_rank,
        )
    except JournalUnavailable as exc:
        raise ApiError(503, "logs_unavailable", str(exc)) from exc

    return {
        "unit": state.settings.probe_unit,
        "source": "journald",
        "count": len(entries),
        "entries": [entry.to_dict() for entry in entries],
    }
