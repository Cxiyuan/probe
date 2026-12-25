"""操作审计查询（T-43）：BFF 自己写操作的留痕，只读。

口径（与中间件一致，见 ``manger/app.py``）：

- 只记**写**操作（``POST``/``PUT``/``PATCH``/``DELETE``），GET 一律不记；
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


class AuditListResponse(BaseModel):
    count: int
    events: list[AuditEvent]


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
    action: str | None = None,
    result: str | None = None,
) -> AuditListResponse:
    """按 ``ts_ms`` 倒序列出审计事件（session 必需，GET 免 CSRF）。

    同步处理器：store 是短连接 SQLite 读，交给 FastAPI 的线程池，不阻塞事件循环
    （同 ``journald`` 读取走 ``asyncio.to_thread`` 的理由）。
    """

    if limit < 1 or limit > MAX_LIMIT:
        raise ApiError(400, "invalid_limit", f"limit must be within 1..{MAX_LIMIT}")
    if since_ms is not None and since_ms < 0:
        raise ApiError(400, "invalid_since", "since_ms must be >= 0")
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
        limit=limit,
        since_ms=since_ms,
        action=needle,
        result=result,
    )
    return AuditListResponse(count=len(rows), events=[_event(row) for row in rows])
