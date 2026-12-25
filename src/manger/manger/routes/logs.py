"""运行日志：读 journald，只读，失败即明确 503。

两个端点共用同一套参数校验与过滤口径：

- ``GET /logs``：一次性读取，返回 JSON 列表；
- ``GET /logs/stream``：``journalctl --follow`` 的 SSE 长连接，供日志页“实时尾随”。
"""

from __future__ import annotations

import asyncio
from typing import Any

from fastapi import APIRouter, Depends, Request
from fastapi.responses import StreamingResponse

from manger.errors import ApiError
from manger.journal import JournalUnavailable, level_rank, read_journal, validate_since
from manger.journal_stream import start_journal_stream
from manger.routes.deps import get_state, require_csrf

router = APIRouter(
    prefix="/api/ui/v1",
    tags=["logs"],
    dependencies=[Depends(require_csrf)],
)

MAX_QUERY_LEN = 128
DEFAULT_STREAM_LINES = 50


def parse_filters(
    *,
    level: str | None,
    q: str | None,
    since: str | None,
) -> tuple[int | None, str]:
    """校验 ``level``/``q``/``since``，返回 ``(min_rank, needle)``。

    实时流与批量读取必须完全同口径，所以校验只写一处：任何一处放宽都会让两个端点
    对同一个请求给出不同结果。
    """

    needle = ""
    if q is not None:
        needle = q.strip()
        if not needle or len(needle) > MAX_QUERY_LEN:
            raise ApiError(
                400,
                "invalid_argument",
                f"q must be 1..{MAX_QUERY_LEN} characters",
            )
        needle = needle.lower()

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

    return min_rank, needle


@router.get("/logs")
async def logs(
    request: Request,
    limit: int = 100,
    level: str | None = None,
    since: str | None = None,
    q: str | None = None,
) -> dict[str, Any]:
    state = get_state(request)
    max_limit = state.settings.log_limit_max
    if limit < 1 or limit > max_limit:
        raise ApiError(400, "invalid_limit", f"limit must be within 1..{max_limit}")

    min_rank, needle = parse_filters(level=level, q=q, since=since)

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

    if needle:
        # 纯子串匹配（大小写不敏感），故意不用 PCRE/正则：q 是用户输入。
        entries = [
            entry
            for entry in entries
            if needle in entry.message.lower() or needle in entry.unit.lower()
        ]

    return {
        "unit": state.settings.probe_unit,
        "source": "journald",
        "q": needle or None,
        "count": len(entries),
        "entries": [entry.to_dict() for entry in entries],
    }


@router.get(
    "/logs/stream",
    response_class=StreamingResponse,
    responses={
        200: {
            "content": {"text/event-stream": {"schema": {"type": "string"}}},
            "description": (
                "SSE 流：每条日志一个 `data: {ts,level,unit,message}` 帧；"
                "无数据 15s 发 `: ping`；运行中失败发 `event: error` 后关闭。"
            ),
        }
    },
)
async def logs_stream(
    request: Request,
    lines: int = DEFAULT_STREAM_LINES,
    level: str | None = None,
    since: str | None = None,
    q: str | None = None,
) -> StreamingResponse:
    """journald 实时尾随。

    ``lines`` 是**过滤前**的回放条数上限（与 ``GET /logs`` 的 ``limit`` 同口径）：
    带 ``q`` 时先回放的若干行可能全被过滤掉，流里只出现命中项。
    """

    state = get_state(request)
    max_limit = state.settings.log_limit_max
    if lines < 1 or lines > max_limit:
        raise ApiError(400, "invalid_limit", f"lines must be within 1..{max_limit}")

    min_rank, needle = parse_filters(level=level, q=q, since=since)

    # 关键：进程必须在返回响应之前起来。起不来就还是普通的 503 JSON，
    # 而不是先 200 再在流里报错（前端对这两种情况的处理完全不同）。
    try:
        stream = await start_journal_stream(
            state.settings.probe_unit,
            lines=lines,
            since=since,
            min_rank=min_rank,
            needle=needle,
        )
    except JournalUnavailable as exc:
        raise ApiError(503, "logs_unavailable", str(exc)) from exc

    return StreamingResponse(
        stream.frames(is_disconnected=request.is_disconnected),
        media_type="text/event-stream",
        headers={
            # SSE 必须禁用缓存与代理缓冲，否则前端只能看到“卡住的最后一行”。
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
        },
    )
