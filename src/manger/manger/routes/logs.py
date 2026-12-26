"""运行日志：读 journald，只读，失败即明确 503。

两个端点共用同一套参数校验与过滤口径：

- ``GET /logs``：一次性读取，返回 JSON 列表；
- ``GET /logs/stream``：``journalctl --follow`` 的 SSE 长连接，供日志页“实时尾随”。

SSE 是长连接，鉴权只在建流时做一次是不够的：会话被吊销（改口令会清空全部会话）之后，
旧流会继续把日志推给已经“登出”的浏览器。所以流内还有两道闸门（QA P2）：

- ``SESSION_RECHECK_S``：按心跳周期复查会话仍有效，失效就发 ``event: error``
  （``unauthenticated``）并结束流；
- ``MAX_STREAM_LIFETIME_S``：单条流的最大生命周期，到期发 ``event: error``
  （``stream_expired``）后关闭，让客户端重连重新走鉴权。
"""

from __future__ import annotations

import asyncio
import sqlite3
import time
from collections.abc import AsyncGenerator, Callable
from contextlib import aclosing
from typing import Any

from fastapi import APIRouter, Depends, Request
from fastapi.responses import StreamingResponse

from manger.errors import ApiError
from manger.journal import JournalUnavailable, level_rank, read_journal, validate_since
from manger.journal_stream import error_frame, start_journal_stream
from manger.routes.deps import AppState, get_state, lookup_session, require_csrf
from manger.schemas import LogsResponse

router = APIRouter(
    prefix="/api/ui/v1",
    tags=["logs"],
    dependencies=[Depends(require_csrf)],
)

MAX_QUERY_LEN = 128
DEFAULT_STREAM_LINES = 50

# 流内复查会话的周期（跟心跳同量级）：改口令后最迟这么久旧流就会被切断。
# ``<= 0`` 表示每帧都查（短 TTL 用例与防御性配置都用得到）。
SESSION_RECHECK_S = 60.0
# 单条流的最大生命周期：到期先发 ``event: error`` 再关闭，客户端重连即续看。
# 刻意不提供「永不收流」的开关：SSE 必须能重新走一次鉴权。
MAX_STREAM_LIFETIME_S = 30 * 60.0


class StreamWatchdog:
    """SSE 流的生命周期闸门：周期性复查会话 + 最大时长兜底。

    时间与“会话是否还有效”都由外部注入（``clock`` / ``is_session_valid``），所以短
    TTL 用例不需要真的等：把 ``session_recheck_s`` 设成 0（每帧都查）或把
    ``max_lifetime_s`` 设成 0（第一帧就到期）就能把两条分支都跑到。
    """

    def __init__(
        self,
        *,
        session_recheck_s: float,
        max_lifetime_s: float,
        is_session_valid: Callable[[], bool],
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.session_recheck_s = session_recheck_s
        self.max_lifetime_s = max_lifetime_s
        self.is_session_valid = is_session_valid
        self.clock = clock
        self.started_at = clock()
        self.checked_at = self.started_at

    def check(self) -> str | None:
        """``None`` = 继续推流；否则返回要发给客户端的错误码（调用方发帧后关流）。"""

        now = self.clock()
        # ``<= 0`` 表示每帧都查（也方便短 TTL 用例），不做成隐式“关闭”。
        if self.session_recheck_s <= 0 or now - self.checked_at >= self.session_recheck_s:
            self.checked_at = now
            if not self.is_session_valid():
                return "unauthenticated"
        # ``max_lifetime_s <= 0`` 表示立刻到期：没有「永不收流」的档位。
        if now - self.started_at >= self.max_lifetime_s:
            return "stream_expired"
        return None


def session_is_valid(request: Request, state: AppState) -> bool:
    """流内会话复查：库故障按“失效”处理（fail-closed，宁断流不可越权推日志）。"""

    try:
        return lookup_session(request, state) is not None
    except sqlite3.Error:
        return False


def end_of_stream_frame(code: str) -> str:
    """流被服务端主动收掉时的错误帧（与 journalctl 失败的帧同格式）。"""

    if code == "stream_expired":
        message = (
            "log stream reached its maximum lifetime "
            f"({int(MAX_STREAM_LIFETIME_S)}s); reconnect to continue tailing"
        )
    else:
        message = "session is no longer valid; sign in again and reconnect"
    return error_frame(message, code)


async def acquire_stream_slot(state: AppState) -> bool:
    """非阻塞地拿一个 SSE 名额：拿不到返回 ``False``，调用方回 429。

    ``asyncio.Semaphore`` 没有非阻塞的 ``acquire``，但 ``locked()`` 为假就说明「还有空位
    且没有等待者」，此时 CPython 的 ``acquire()`` 只做 ``_value -= 1``，不让出事件循环。
    因此在单事件循环里「检查 + 获取」是原子的，这里永远不会把请求挂起。

    先检查后获取还有一层意义：只要有一个流在排队（等名额），``locked()`` 必为真，
    后来者拿到的是 429 而不是无限排队。
    """

    semaphore = state.log_stream_semaphore
    if semaphore.locked():
        return False
    await semaphore.acquire()
    state.log_streams_active += 1
    return True


def release_stream_slot(state: AppState) -> None:
    """归还名额：计数减一 + ``release``，供 ``finally`` 与启动失败路径共用。

    这是唯一的幂等点：计数归零后再调用是 no-op，名额不会被“还”成超过上限。
    路由里「启动失败」与「生成器 finally」互斥（流没起来就不会有生成器），
    所以每个成功取到的名额恰好归还一次。
    """

    if state.log_streams_active <= 0:
        return
    state.log_streams_active -= 1
    state.log_stream_semaphore.release()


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


@router.get("/logs", response_model=LogsResponse)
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


# 下面这个是 SSE 流，不挂 JSON 响应模型（帧格式写在 ``responses`` 里）。
@router.get(
    "/logs/stream",
    response_class=StreamingResponse,
    responses={
        200: {
            "content": {"text/event-stream": {"schema": {"type": "string"}}},
            "description": (
                "SSE 流：每条日志一个 `data: {ts,level,unit,message}` 帧；"
                "无数据 15s 发 `: ping`；运行中失败发 `event: error` 后关闭。"
                "流内每 60s 复查会话（失效发 `event: error` + `unauthenticated`），"
                "且单条流最长 30min（到期发 `event: error` + `stream_expired` 后关闭，"
                "客户端重连即可）。"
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

    # 并发上限：名额满就直接 429，绝不启动 journalctl（否则“限额”只是心理安慰）。
    # message 带上上限与当前活动数，UI 能直接告诉用户是谁占着名额。
    if not await acquire_stream_slot(state):
        raise ApiError(
            429,
            "too_many_streams",
            "too many concurrent log streams: "
            f"max {state.settings.log_stream_max}, active {state.log_streams_active}",
        )

    # 名额可能经由两条互斥的路径归还：启动失败（下面）与流结束/断开的 finally。
    # 流没起来就没有生成器，所以每个名额只会归还一次（详见 release_stream_slot）。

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
        # 503 发生在拿到名额之后：先归还再报错，否则这一格永远回不来。
        release_stream_slot(state)
        raise ApiError(503, "logs_unavailable", str(exc)) from exc
    except BaseException:
        # 取消/意外异常同样不能漏掉名额，然后原样抛出（含 CancelledError）。
        release_stream_slot(state)
        raise

    async def frames() -> AsyncGenerator[str, None]:
        """包一层只为落名额：正常结束、运行中异常、客户端断开都由 finally 归还。

        除 journalctl 自己的帧外，这里还按 ``StreamWatchdog`` 复查会话与总时长：
        会话失效（如改口令吊销全部会话）或到达最大生命周期，就发一帧 ``event: error``
        并结束流，而不是继续把日志推给已经失效的会话。
        """

        watchdog = StreamWatchdog(
            session_recheck_s=SESSION_RECHECK_S,
            max_lifetime_s=MAX_STREAM_LIFETIME_S,
            is_session_valid=lambda: session_is_valid(request, state),
        )
        try:
            # ``aclosing``：提前结束（会话失效/到期/客户端断开）时立即关掉内层生成器，
            # 它的 finally 才会 terminate journalctl；不靠 GC 回收异步生成器的时机。
            async with aclosing(
                stream.frames(is_disconnected=request.is_disconnected)
            ) as lines:
                async for frame in lines:
                    expired = watchdog.check()
                    if expired is not None:
                        yield end_of_stream_frame(expired)
                        return
                    yield frame
        finally:
            release_stream_slot(state)

    return StreamingResponse(
        frames(),
        media_type="text/event-stream",
        headers={
            # SSE 必须禁用缓存与代理缓冲，否则前端只能看到“卡住的最后一行”。
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
        },
    )
