"""BFF 响应的 Pydantic 模型：BFF **自己生成**的响应全部建模。

存在理由：没有 ``response_model`` 的路由在 OpenAPI 里是「自由 dict」，生成的
``schema.d.ts`` 只能是 ``Record<string, unknown>``，前端的 ``*Projection`` 收不窄，
字段漂移也无人发现。W14（T-71）先覆盖 QA 点名的关键写读路径，W17（T-73）补上其余
自有响应（rules/logs/stats history/system/settings/restart/healthz）。

建模口径：字段集合与现行响应逐字段一致，所以加上 ``response_model`` 后响应体不变
（FastAPI 会按模型过滤/校验，漏字段会被现有响应测试抓到）。**探针透传**的端点
（``GET /stats``、``GET /engines``、``GET /config``）不建模，深层结构
（``probe.health``/``engines``/``stats``、``/system`` 的 ``probe.error``）留
``dict[str, Any] | None``：它们由 probe 的 HTTP 契约定义，BFF 不再造一份会腐化的
影子 schema。
"""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field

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


class ChangePasswordResponse(SessionResponse):
    """``POST /settings/password``：新会话（同 ``SessionResponse``）+ 吊销数。

    改口令是凭据轮换：``sessions_revoked`` 是被作废的旧会话数，新会话已通过
    ``Set-Cookie`` 下发。继承 ``SessionResponse`` 是为了让 UI 继续用同一套会话投影，
    只多一个字段（QA P2：这个端点以前没挂 ``response_model``，OpenAPI 里是自由 dict）。
    """

    sessions_revoked: int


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


# ---- 规则 -------------------------------------------------------------


class Rule(BaseModel):
    """单条规则（probe 的 filters 记录）；``dst_port`` 可以是数字或 ``"any"``。"""

    id: int
    src_ip: str
    dst_ip: str
    dst_port: int | str
    proto: str
    created_at: str | None = None
    updated_at: str | None = None


class RuleResponse(BaseModel):
    """``GET|PUT /rules/{id}`` 与 ``POST /rules``（201）：单条规则封套。"""

    rule: Rule


class RulesResponse(BaseModel):
    """``GET /rules``：过滤后的规则列表 + 条数。"""

    rules: list[Rule]
    count: int


class ExportDocument(BaseModel):
    """``GET /rules/export``：导出的 JSON 文件（``schema`` 是文件格式标识）。

    字段名带下划线 + ``alias``：``schema`` 与 ``BaseModel.schema`` 撞名，直接当字段名
    会触发 pydantic 的 shadows-attribute 警告；``alias`` 保证 JSON 与 OpenAPI 里的键
    仍是 ``schema``（FastAPI 序列化与生成 schema 都走 ``by_alias``）。
    """

    schema_: str = Field(alias="schema")
    exported_at: str
    count: int
    rules: list[Rule]


class DeleteResult(BaseModel):
    """``DELETE /rules/{id}`` 与 ``POST /rules/delete``：删掉的条数。"""

    deleted: int


class ImportItemError(BaseModel):
    """导入时 probe 拒绝单条规则的原因（与错误封套的 ``error`` 同构）。"""

    code: str
    message: str


class ImportItemResult(BaseModel):
    """逐条导入结果：成功带 ``rule``，失败带 ``error``，不成功的一侧是 null。

    ``shape_ok`` 只在 ``dry_run``（``validation=shape_only``）里出现：它只表示 BFF 的
    形状校验过了，**不代表** probe 的语义校验会放行。
    """

    index: int
    ok: bool
    shape_ok: bool | None = None
    rule: Rule | None = None
    error: ImportItemError | None = None


class ImportResult(BaseModel):
    """``POST /rules/import``：试运行只回 ``count``，真导入回 ``created``/``failed``。

    两种形态共用这个模型；路由用 ``response_model_exclude_none=True`` 输出，所以没值的
    顶层/逐条字段不会以 null 出现，响应体与建模前逐字段一致。
    ``validation`` 在试运行时是 ``"shape_only"``（BFF 只验形状、没跑 probe 语义校验），
    真导入时为 null（不输出）。
    """

    dry_run: bool
    count: int | None = None
    created: int | None = None
    failed: int | None = None
    validation: str | None = None
    results: list[ImportItemResult]


# ---- 日志 -------------------------------------------------------------


class LogEntry(BaseModel):
    """一条 journald 记录（与 SSE 帧的 ``data`` 同构）。"""

    ts: str
    level: str
    unit: str
    message: str


class LogsResponse(BaseModel):
    """``GET /logs``：一次性读取的日志列表；``q`` 是规范化后的关键字（没给就是 null）。"""

    unit: str
    source: str
    q: str | None = None
    count: int
    entries: list[LogEntry]


# ---- 历史采样 ---------------------------------------------------------


class StatsSample(BaseModel):
    """一条采样（``sampler.StatsSample.to_dict()`` 的逐字段镜像）。"""

    ts_ms: int
    uptime_ms: int
    captured_packets: int
    captured_bytes: int
    matched_packets: int
    filtered_out_packets: int
    accepted_packets: int
    queue_drops: int
    all_down_drops: int
    captured_pps_1s: int
    engine: str
    engine_state: str
    engine_sent_packets: int
    engine_send_errors: int
    engine_mtu_errors: int


class HistoryResponse(BaseModel):
    """``GET /stats/history``：窗口参数回显 + 采样序列 + 降采样标识。

    ``count`` 是**本次返回**的样本条数；``sampled=true`` 时 ``stride = ceil(n / 5000)``，
    序列是窗口内 ``n`` 条样本的等距子集（含首尾）。客户端必须把 ``sampled`` 画成
    「抽样」标记，不能把 ``count`` 当成窗口里的真实条数（QA P1）。
    """

    window_s: int
    requested: str
    retention_s: int
    interval_s: float
    source: str
    count: int
    sampled: bool = False
    stride: int = 1
    samples: list[StatsSample]


# ---- 系统 / 健康检查 ---------------------------------------------------


class SystemBffInfo(BaseModel):
    """``GET /system`` 的 ``bff`` 段：BFF 版本/阶段/契约/运行时长与探针地址。"""

    version: str
    phase: str
    contract: str
    uptime_s: float
    probe_url: str


class SystemProbeInfo(BaseModel):
    """``GET /system`` 的 ``probe`` 段：只取 health 里 UI 要用的四个字段。"""

    available: bool
    version: str | None = None
    contract: str | None = None
    uptime_ms: int | None = None
    error: dict[str, Any] | None = None


class SystemState(BaseModel):
    """``GET /system``：本机 unit/进程 + 探针版本 + BFF 自身信息，缺失只降级不 5xx。"""

    generated_at_ms: int
    bff: SystemBffInfo
    unit: SystemUnit | None = None
    process: SystemProcess | None = None
    degraded: bool
    probe: SystemProbeInfo


class HealthzResponse(BaseModel):
    """``GET /healthz``（公开）：只回存活与版本，不泄漏任何状态。"""

    status: str
    service: str
    version: str
    phase: str
    contract: str


# ---- 版本清单 ---------------------------------------------------------


class VersionBff(BaseModel):
    """``GET /version`` 的 ``bff`` 段：BFF 自身版本/阶段/契约（无运行时长）。"""

    version: str
    phase: str
    contract: str


class VersionProbe(BaseModel):
    """``GET /version`` 的 ``probe`` 段：探针可达性与 health 里的版本/契约。

    ``reachable=false`` 时 ``version``/``contract`` 为 null，``error`` 带 code/message；
    探针不可达不算 5xx。
    """

    reachable: bool
    version: str | None = None
    contract: str | None = None
    error: dict[str, Any] | None = None


class VersionHelper(BaseModel):
    """``GET /version`` 的 ``helper`` 段：helper 的版本清单（helper ``version`` 动作）。

    ``available=false``（socket 不在、超时、非法帧、helper 报错）时 ``version``/
    ``probe_version``/``upgrade_enabled`` 为 null，``error`` 带 code/message。
    ``probe_version`` 是 helper 跑 ``probe --version`` 的结果，查不到时也是 null，
    但那时 helper 本身可用（``available=true``）。
    """

    available: bool
    version: str | None = None
    probe_version: str | None = None
    upgrade_enabled: bool | None = None
    error: dict[str, Any] | None = None


class VersionConnector(BaseModel):
    """``GET /version`` 的 ``connector`` 段：connector 版本尚未暴露，固定 null + 原因。"""

    version: str | None = None
    reason: str


class VersionResponse(BaseModel):
    """``GET /version``：BFF/probe/helper 三方版本；任何一方不可用仍是 200。"""

    bff: VersionBff
    probe: VersionProbe
    helper: VersionHelper
    connector: VersionConnector


# ---- 设置页 -----------------------------------------------------------


class SettingsBff(BaseModel):
    """``GET /settings`` 的 ``bff`` 段：监听地址与库路径。"""

    version: str
    phase: str
    contract: str
    uptime_s: float
    host: str
    port: int
    db_path: str


class SettingsProbe(BaseModel):
    """``GET /settings`` 的 ``probe`` 段：探针地址/unit/鉴权方式。"""

    base_url: str
    unit: str
    api_scope: str
    probe_auth: str


class SettingsSecurity(BaseModel):
    """``GET /settings`` 的 ``security`` 段：Cookie/会话/口令策略与当前会话数。"""

    admin_username: str
    cookie_name: str
    cookie_secure: bool
    session_ttl_s: int
    min_password_len: int
    password_initialized: bool
    active_sessions: int


class SettingsSampler(BaseModel):
    """``GET /settings`` 的 ``sampler`` 段：采样开关/窗口与落库计数。"""

    enabled: bool
    interval_s: float
    retention_s: int
    persist_retention_s: int
    samples: int
    persisted_samples: int
    persist_errors: int


class SettingsLogs(BaseModel):
    """``GET /settings`` 的 ``logs`` 段：日志来源/上限与 SSE 名额观测值。"""

    source: str
    unit: str
    limit_max: int
    query_max_len: int
    stream_max: int
    active_streams: int


class Capability(BaseModel):
    """能力矩阵的一项：UI 据此渲染「已开放 / 待开放 + 依赖什么」。"""

    id: str
    available: bool
    path: str | None = None
    requires: str | None = None


class SettingsResponse(BaseModel):
    """``GET /settings``：只读运行参数 + 能力矩阵。"""

    generated_at_ms: int
    bff: SettingsBff
    probe: SettingsProbe
    security: SettingsSecurity
    sampler: SettingsSampler
    logs: SettingsLogs
    capabilities: list[Capability]


# ---- 配置草稿 / 校验 / 应用 / revisions / 重启 ----------------------------------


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


class RestartResponse(BaseModel):
    """``POST /system/restart``：helper 的 ``systemctl restart`` 结果（stderr 尾部）。"""

    unit: str
    exit_code: int
    stderr_tail: str


__all__ = [
    "ApplyResponse",
    "BffInfo",
    "Capability",
    "ChangePasswordResponse",
    "DeleteResult",
    "DraftResponse",
    "ExportDocument",
    "HealthzResponse",
    "HistoryResponse",
    "ImportItemError",
    "ImportItemResult",
    "ImportResult",
    "LogEntry",
    "LogsResponse",
    "OverviewResponse",
    "ProbeOverview",
    "RestartResponse",
    "RevisionEntry",
    "RevisionsResponse",
    "RollbackResponse",
    "Rule",
    "RuleResponse",
    "RulesResponse",
    "SamplerOverview",
    "SessionResponse",
    "SettingsBff",
    "SettingsLogs",
    "SettingsProbe",
    "SettingsResponse",
    "SettingsSampler",
    "SettingsSecurity",
    "StatsSample",
    "SystemBffInfo",
    "SystemOverview",
    "SystemProbeInfo",
    "SystemProcess",
    "SystemState",
    "SystemUnit",
    "ValidateResponse",
    "VersionBff",
    "VersionConnector",
    "VersionHelper",
    "VersionProbe",
    "VersionResponse",
]
