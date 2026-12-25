"""操作审计查询（T-43）：BFF 自己写操作的留痕，只读。

口径（与中间件一致，见 ``manger/app.py``）：

- 只记**写**操作（``POST``/``PUT``/``PATCH``/``DELETE``），GET 一律不记；
- 只记**已登记**的写路径（``manger/app.py::AUDIT_ACTIONS`` 的固定路径全等，加
  `PUT|DELETE /rules/<一段>` 与 `POST /config/revisions/<一段>/rollback` 两条受限正则）；
  未登记路径（含多一段的子路径、方法不对的 404/405）不落库，避免任意本机进程用
  404/415 请求灌满 90 天表；
- 记录的是「谁（actor）在什么时候对哪个路径做了什么动作（action）、结果如何
  （status/result）」，**不**记请求体、Cookie、CSRF token、Authorization；
- 不复制 probe 的规则真身：``path`` 是 BFF 路径，规则内容只在 probe 库里。

helper 侧的审计仍走 journald（见 ``src/helper``），这里只负责 BFF 这一层。
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel

from manger.errors import ApiError
from manger.routes.deps import get_state, require_csrf
from manger.store import AuditRow

router = APIRouter(
    prefix="/api/ui/v1",
    tags=["audit"],
    dependencies=[Depends(require_csrf)],
)

DEFAULT_LIMIT = 100
MAX_LIMIT = 500
MAX_ACTION_LEN = 64
# SQLite 的 INTEGER 是有符号 64 位：超过它绑定时会抛 OverflowError（真 500）。
# 上限写死成 2^63-1，任何超界的时间戳都在路由层就回 400。
MAX_TS_MS = 2**63 - 1
# 与中间件的结果分类一一对应：2xx/3xx=ok、401/403=denied、其余 4xx=failed、5xx=error。
AUDIT_RESULTS: tuple[str, ...] = ("ok", "denied", "failed", "error")


class AuditEvent(BaseModel):
    """一条审计事件。字段是白名单，没有 detail，也就没有夹带请求体的可能。"""

    id: int
    ts_ms: int
    actor: str
    method: str
    path: str
    status: int
    result: str
    action: str
    client_ip: str


class AuditCursor(BaseModel):
    """翻页游标：与列表排序键 ``(ts_ms, id)`` 一一对应，作为下一页的上界（不含）。"""

    ts_ms: int
    id: int


class AuditListResponse(BaseModel):
    """一页审计事件；``events`` 形状不变，``has_more``/``next_cursor`` 是追加字段。"""

    count: int
    events: list[AuditEvent]
    has_more: bool = False
    next_cursor: AuditCursor | None = None


def _event(row: AuditRow) -> AuditEvent:
    return AuditEvent(
        id=row.id,
        ts_ms=row.ts_ms,
        actor=row.actor,
        method=row.method,
        path=row.path,
        status=row.status,
        result=row.result,
        action=row.action,
        client_ip=row.client_ip,
    )


@router.get("/audit", response_model=AuditListResponse)
def read_audit(
    request: Request,
    limit: int = DEFAULT_LIMIT,
    since_ms: int | None = None,
    before_ts_ms: int | None = None,
    before_id: int | None = None,
    action: str | None = None,
    result: str | None = None,
) -> AuditListResponse:
    """按 ``ts_ms DESC, id DESC`` 倒序列出审计事件（session 必需，GET 免 CSRF）。

    翻页用 ``(ts_ms, id)`` 逆向游标：把上页的 ``next_cursor`` 原样回传给
    ``before_ts_ms`` + ``before_id``（两者必须同时给），就能绕过 ``limit`` 上限看到
    更早的事件；``has_more=false`` 时 ``next_cursor`` 为 ``null``。

    同步处理器：store 是短连接 SQLite 读，交给 FastAPI 的线程池，不阻塞事件循环
    （同 ``journald`` 读取走 ``asyncio.to_thread`` 的理由）。
    """

    if limit < 1 or limit > MAX_LIMIT:
        raise ApiError(400, "invalid_limit", f"limit must be within 1..{MAX_LIMIT}")
    if since_ms is not None and not 0 <= since_ms <= MAX_TS_MS:
        raise ApiError(400, "invalid_since", f"since_ms must be within 0..{MAX_TS_MS}")
    if (before_ts_ms is None) != (before_id is None):
        raise ApiError(
            400,
            "invalid_argument",
            "before_ts_ms and before_id must be provided together",
        )
    if before_ts_ms is not None and not 0 <= before_ts_ms <= MAX_TS_MS:
        raise ApiError(
            400, "invalid_argument", f"before_ts_ms must be within 0..{MAX_TS_MS}"
        )
    if before_id is not None and not 1 <= before_id <= MAX_TS_MS:
        raise ApiError(
            400, "invalid_argument", f"before_id must be within 1..{MAX_TS_MS}"
        )
    needle = action.strip() if action is not None else None
    if needle is not None and (not needle or len(needle) > MAX_ACTION_LEN):
        raise ApiError(
            400,
            "invalid_argument",
            f"action must be 1..{MAX_ACTION_LEN} characters",
        )
    if result is not None and result not in AUDIT_RESULTS:
        raise ApiError(
            400,
            "invalid_argument",
            "result must be one of " + ", ".join(AUDIT_RESULTS),
        )

    rows = get_state(request).store.list_audit(
        limit=limit + 1,  # 多取一条：只用来判断 has_more，不返回给客户端
        since_ms=since_ms,
        action=needle,
        result=result,
        before_ts_ms=before_ts_ms,
        before_id=before_id,
    )
    has_more = len(rows) > limit
    page = rows[:limit]
    next_cursor: AuditCursor | None = None
    if has_more and page:
        tail = page[-1]
        next_cursor = AuditCursor(ts_ms=tail.ts_ms, id=tail.id)
    return AuditListResponse(
        count=len(page),
        events=[_event(row) for row in page],
        has_more=has_more,
        next_cursor=next_cursor,
    )
