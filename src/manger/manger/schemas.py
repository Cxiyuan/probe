"""BFF 响应的 Pydantic 模型（只覆盖 QA 点名的关键端点）。

存在理由：没有 ``response_model`` 的路由在 OpenAPI 里是「自由 dict」，生成的
``schema.d.ts`` 只能是 ``Record<string, unknown>``，前端的 ``*Projection`` 收不窄，
字段漂移也无人发现。这里只给**关键写读路径**建模，其余端点（rules/logs/settings/
system 与 probe 透传）保持现状，分批推进。

建模口径：字段集合与现行响应逐字段一致，所以加上 ``response_model`` 后响应体不变
（FastAPI 会按模型过滤/校验，漏字段会被现有响应测试抓到）。探针透传的深层结构
（``probe.health``/``engines``/``stats``）不在这里复制，留 ``dict[str, Any] | None``：
它们由 probe 的 HTTP 契约定义，BFF 不再造一份会腐化的影子 schema。
"""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel

# ---- 认证 / 会话 -------------------------------------------------------


class SessionResponse(BaseModel):
    """``/auth/login``、``/auth/bootstrap``、``/auth/session``、``/auth/logout``。

    ``expires_at`` 是 Unix 秒；``phase`` 只在真会话里有值，logout 与匿名态返回 null
    （字段存在并可为 null，而不是从 schema 里消失）。
    """

    authenticated: bool
    username: str | None = None
    csrf_token: str | None = None
    expires_at: int | None = None
    phase: str | None = None


# ---- 概览 -------------------------------------------------------------


class BffInfo(BaseModel):
    """BFF 自身的版本/阶段/契约与进程运行时长。"""

    version: str
    phase: str
    contract: str
    uptime_s: float


class ProbeOverview(BaseModel):
    """探针聚合态；``available=false`` 时三个 data 字段为 null，``error`` 带 code/message。"""

    available: bool
    base_url: str
    unit: str
    health: dict[str, Any] | None = None
    engines: dict[str, Any] | None = None
    stats: dict[str, Any] | None = None
    error: dict[str, Any] | None = None


class SystemUnit(BaseModel):
    """``systemctl show`` 的只读快照（sysinfo.UnitStatus）。"""

    unit: str
    active_state: str
    sub_state: str
    main_pid: int
    restarts: int
    exec_main_start: str


class SystemProcess(BaseModel):
    """``/proc/<pid>/stat`` 的只读快照（sysinfo.ProcInfo）。"""

    pid: int
    state: str
    threads: int
    rss_bytes: int


class SystemOverview(BaseModel):
    """本机 unit + 进程；任一环缺失只置 null 并 ``degraded=true``。"""

    unit: SystemUnit | None = None
    process: SystemProcess | None = None
    degraded: bool


class SamplerOverview(BaseModel):
    """采样器参数与计数器。"""

    interval_s: float
    retention_s: int
    samples: int
    errors: int
    last_ts_ms: int | None = None
    persist_retention_s: int
    persist_errors: int


class OverviewResponse(BaseModel):
    """``GET /overview``：一次请求喂满概览页。"""

    generated_at_ms: int
    cached: bool
    bff: BffInfo
    probe: ProbeOverview
    system: SystemOverview
    sampler: SamplerOverview


# ---- 配置草稿 / 校验 / 应用 / revisions --------------------------------


class DraftResponse(BaseModel):
    """``GET|PUT /config/draft``：规范化后的草稿全文与它自己的 revision。"""

    revision: str
    sha256: str
    size: int
    created_at: int
    content: str


class ValidateResponse(BaseModel):
    """``POST /config/validate``：probe 拒绝也是 200，用 ``valid=false`` 表达。"""

    revision: str
    valid: bool
    exit_code: int
    stderr_tail: str


class ApplyResponse(BaseModel):
    """``POST /config/apply``：helper 结果 + 本次用掉的草稿 revision。"""

    path: str
    revision: str
    previous_revision: str
    backup: str | None = None
    restarted: bool
    draft_revision: str


class RevisionEntry(BaseModel):
    """``.revisions/`` 下的一份备份（不含内容）。"""

    revision: str
    size: int
    created_at: str


class RevisionsResponse(BaseModel):
    """``GET /config/revisions``：备份列表（新→旧）+ 当前生效 revision。"""

    revisions: list[RevisionEntry]
    active: str


class RollbackResponse(BaseModel):
    """``POST /config/revisions/{rev}/rollback``：回滚本身就是一次 apply。"""

    path: str
    revision: str
    previous_revision: str
    backup: str | None = None
    restarted: bool
    rolled_back_from: str


__all__ = [
    "ApplyResponse",
    "BffInfo",
    "DraftResponse",
    "OverviewResponse",
    "ProbeOverview",
    "RevisionEntry",
    "RevisionsResponse",
    "RollbackResponse",
    "SamplerOverview",
    "SessionResponse",
    "SystemOverview",
    "SystemProcess",
    "SystemUnit",
    "ValidateResponse",
]
