/**
 * 前端消费的 BFF 类型（T-50 / W16 / W20：契约唯一来源是生成 schema）。
 *
 * - 请求体：直接取生成契约的 `components["schemas"]`（`SchemaOf<...>`），BFF 改字段
 *   会让调用点编译失败；
 * - 响应体（已建模端点）：BFF 声明了 `response_model` 的端点直接派生
 *   `OpOk<operation>`（创建类端点用 `OpCreated`）—— `/auth/*`、`/healthz`、`/overview`、
 *   `/stats/history`、`/rules*`、`/logs`、`/settings`、`/system`、`/audit`、
 *   `/config/draft|validate|apply|revisions|rollback`、`/system/restart`。这些端点没有
 *   UI 侧投影，字段改名/改类型会立刻在 typecheck 里暴露。
 * - 响应体（未建模端点）：`GET /stats`、`GET /engines`、`POST /engines/zeek/check`
 *   （probe 透传）与 `GET /config`（有效配置，凭据脱敏后仍是自由 dict）继续用
 *   `SchemaOr<operation, UI 侧投影>` 回落到下面的手写投影；`POST /settings/password`
 *   也是自由 dict（`SessionResponse` + `sessions_revoked`），同样保留投影。BFF 补模型后
 *   `SchemaOr` 会自动切到生成类型，投影随之作废。
 * - 错误封套：`errors.py` 冻结的 `{"error": {...}}`，OpenAPI 里没有对应 schema
 *   （只有 422 的 `HTTPValidationError`），只能手写。
 *
 * 路径与端点名的派生见 `./contract`（`ApiPath`、`OpOk`、`SchemaOf`…）。
 */
import type { OpCreated, OpOk, SchemaOf, SchemaOr } from "./contract"

export type {
  ApiPath,
  ApiPathArg,
  OpCreated,
  OpOk,
  OpRequest,
  SchemaOf,
  ValidationErrorBody,
} from "./contract"

/** `errors.py` 的冻结错误封套；`detail` 按错误码各自定义（见 T-51）。 */
export interface ApiErrorEnvelope {
  error: {
    code: string
    message: string
    detail?: unknown
  }
}

// ——— 会话 ———

/**
 * `GET /auth/session`：契约里的 `SessionResponse`（`expires_at` 是 Unix 秒，`phase`
 * 只在真会话里有值，匿名态/logout 的字段存在但为 null）。
 */
export type SessionResponse = OpOk<"session_info_api_ui_v1_auth_session_get">

/** `POST /auth/login`：与 `GET /auth/session` 共用契约模型。 */
export type LoginResponse = OpOk<"login_api_ui_v1_auth_login_post">

/** `POST /auth/bootstrap`：与 `GET /auth/session` 共用契约模型。 */
export type BootstrapResponse = OpOk<"bootstrap_api_ui_v1_auth_bootstrap_post">

/** `POST /auth/logout`：登出后返回匿名会话。 */
export type LogoutResponse = OpOk<"logout_api_ui_v1_auth_logout_post">

/** UI 侧投影：`POST /settings/password`（改口令后重发会话，多一个撤销计数）。 */
export interface PasswordChangeProjection {
  authenticated: boolean
  username: string | null
  csrf_token: string | null
  expires_at: number | null
  sessions_revoked: number
}

export type PasswordChangeResponse = SchemaOr<
  "change_password_api_ui_v1_settings_password_post",
  PasswordChangeProjection
>

/** `GET /healthz`（公开）：契约里的 `HealthzResponse`，只回存活与版本。 */
export type HealthzResponse = OpOk<"healthz_api_ui_v1_healthz_get">

// ——— 概览 ———

/**
 * 探针子对象视图：契约里 `ProbeOverview` 的 `health`/`engines`/`stats`/`error` 仍是
 * `{[key: string]: unknown}`（BFF 还没给这几块建模），概览页用这些视图读取已知字段。
 * 等 BFF 补上子模型，页面改为直接读生成类型并删掉这里。
 *
 * `StatsPayload`/`EnginesPayload` 同时是 `GET /stats`、`GET /engines` 两个 probe 透传
 * 端点的 UI 侧投影（见文件末尾的 `StatsResponse`/`EnginesResponse`）。
 */
export interface Counter {
  packets: number
  bytes: number
}

export interface EngineInfo {
  engine?: string
  veth?: string
  peer?: string
  state?: string
  available?: boolean
  detail?: string
  checked_at_ms?: number
  created_by_program?: boolean
  peer_up_seen?: boolean
  effective_mtu?: number
  mtu_errors?: number
  veth_status?: string
}

export interface EnginesPayload {
  checked_at_ms?: number
  engines?: EngineInfo[]
}

export interface RateBucket {
  last_1s?: Counter
  last_5s?: Counter
  last_60s?: Counter
}

export interface StatsEngine {
  engine?: string
  sent?: Counter
  send_errors?: Counter
  mtu_errors?: Counter
  unavailable_drops?: Counter
  rates?: RateBucket
}

export interface StatsPayload {
  uptime_ms?: number
  captured?: Counter
  matched?: Counter
  filtered_out?: Counter
  accepted?: Counter
  queue_drops?: Counter
  all_down_drops?: Counter
  rates?: { captured?: RateBucket }
  engines?: StatsEngine[]
}

export interface HealthPayload {
  status?: string
  version?: string
  contract?: string
  uptime_ms?: number
}

export interface ProbeErrorInfo {
  code: string
  message: string
  upstream_status?: number
}

/** `GET /overview`：契约里的 `OverviewResponse`（system/sampler 也已是具名模型）。 */
export type OverviewResponse = OpOk<"overview_api_ui_v1_overview_get">

// ——— 历史采样 ———

/** 一条采样：契约里的 `StatsSample`（`sampler.StatsSample.to_dict()` 的镜像）。 */
export type StatsSample = SchemaOf<"StatsSample">

/** `GET /stats/history`：窗口参数回显 + 采样序列。 */
export type HistoryResponse = OpOk<"stats_history_api_ui_v1_stats_history_get">

// ——— 规则 ———

/** 单条规则：契约里的 `Rule`（`dst_port` 可以是数字或 `"any"`）。 */
export type Rule = SchemaOf<"Rule">

/** `GET /rules`：过滤后的规则列表 + 条数。 */
export type RulesResponse = OpOk<"list_rules_api_ui_v1_rules_get">

/**
 * 单条规则封套 `{rule}`：`GET`/`PUT /rules/{rule_id}` 的 200 与 `POST /rules` 的
 * 201 在契约里共用 `RuleResponse`。
 */
export type RuleResponse = SchemaOf<"RuleResponse">

/** `POST /rules` 的 201 响应（与 `RuleResponse` 同一个模型，单独派生以锁住状态码）。 */
export type RuleCreated = OpCreated<"create_rule_api_ui_v1_rules_post">

export interface RuleFilters {
  src_ip: string
  dst_ip: string
  proto: string
}

/** `GET /rules/export`：导出的 JSON 文件（`schema` 是文件格式标识）。 */
export type ExportDocument = OpOk<"export_rules_api_ui_v1_rules_export_get">

/**
 * `POST /rules/import`：试运行只回 `count`，真导入回 `created`/`failed`；逐条结果在
 * `results`（成功带 `rule`，失败带 `error`，另一侧是 null）。
 */
export type ImportResult = OpOk<"import_rules_api_ui_v1_rules_import_post">

/** `DELETE /rules/{rule_id}` 与 `POST /rules/delete`：删掉的条数。 */
export type RulesDeleteResult = OpOk<"delete_rules_api_ui_v1_rules_delete_post">

/**
 * 规则写请求体。规则写端点在契约里仍是裸 dict（没有 `RuleBody`），所以这里只从
 * 生成的 `Rule` 取可写字段；BFF 补 `RuleBody` 后应改为 `SchemaOf<"RuleBody">`。
 */
export type RuleInput = Pick<Rule, "src_ip" | "dst_ip" | "dst_port" | "proto">

// ——— 日志 ———

/** 一条 journald 记录：契约里的 `LogEntry`（与 SSE 帧的 `data` 同构）。 */
export type LogEntry = SchemaOf<"LogEntry">

/** `GET /logs`：一次性读取的日志列表（`q` 是规范化后的关键字，没给就是 null）。 */
export type LogsResponse = OpOk<"logs_api_ui_v1_logs_get">

// ——— 设置 ———

/** 能力矩阵的一项：契约里的 `Capability`（UI 据此渲染「已开放 / 待开放」）。 */
export type Capability = SchemaOf<"Capability">

/** `GET /settings`：契约里的 `SettingsResponse`（bff/probe/security/sampler/logs 都是具名模型）。 */
export type SettingsResponse = OpOk<"read_settings_api_ui_v1_settings_get">

// ——— 审计 ———

/** 一条审计事件：契约里的 `AuditEvent`（字段是白名单，没有 detail）。 */
export type AuditEvent = SchemaOf<"AuditEvent">

/** `GET /audit`：按 `ts_ms` 倒序的审计事件列表（本轮只补类型，页面另做）。 */
export type AuditListResponse = OpOk<"read_audit_api_ui_v1_audit_get">

// ——— 系统 ———

/** `GET /system`：契约里的 `SystemState`（unit/process 缺失只降级不 5xx）。 */
export type SystemState = OpOk<"system_info_api_ui_v1_system_get">

// ——— 配置管理（BFF /api/ui/v1/config*，写操作经 root helper） ———

/** UI 侧投影：`GET /config`（有效配置，凭据已脱敏；probe 透传，仍是自由 dict）。 */
export interface EffectiveConfigProjection {
  config: unknown
  redacted: boolean
  auth_enabled: boolean
}

export type EffectiveConfigResponse = SchemaOr<
  "effective_config_api_ui_v1_config_get",
  EffectiveConfigProjection
>

/** `GET`/`PUT /config/draft` 的响应：契约里的 `DraftResponse`（`created_at` 是 epoch 毫秒）。 */
export type ConfigDraft = OpOk<"read_draft_api_ui_v1_config_draft_get">

/** `POST /config/validate`：probe 拒绝也是 200，用 `valid=false` 表达。 */
export type ConfigValidationResult =
  OpOk<"validate_config_api_ui_v1_config_validate_post">

/** `POST /config/apply` 的响应。 */
export type ConfigApplyResult = OpOk<"apply_config_api_ui_v1_config_apply_post">

/** `POST /config/revisions/{revision}/rollback` 的响应（多一个 `rolled_back_from`）。 */
export type ConfigRollbackResult =
  OpOk<"rollback_config_api_ui_v1_config_revisions__revision__rollback_post">

/** 历史版本条目：契约里的 `RevisionEntry`（`GET /config/revisions` 的数组元素）。 */
export type ConfigRevision = SchemaOf<"RevisionEntry">

/** `GET /config/revisions`：备份列表（新→旧）+ 当前生效 revision。 */
export type ConfigRevisionsResponse =
  OpOk<"list_revisions_api_ui_v1_config_revisions_get">

/** `POST /system/restart`：契约里的 `RestartResponse`（helper 的 systemctl 结果）。 */
export type RestartResponse =
  OpOk<"restart_probe_api_ui_v1_system_restart_post">

// ——— 仍是自由 dict 的 probe 透传端点 ———

/**
 * UI 侧投影：`GET /stats`（probe 的 stats 原样透传，BFF 没有 `response_model`）。
 * 与概览页读 `overview.probe.stats` 用的是同一份视图。
 */
export type StatsResponse = SchemaOr<"stats_api_ui_v1_stats_get", StatsPayload>

/** UI 侧投影：`GET /engines`（probe 的 engines 原样透传，BFF 没有 `response_model`）。 */
export type EnginesResponse = SchemaOr<
  "engines_api_ui_v1_engines_get",
  EnginesPayload
>

// ——— 请求体（全部来自生成契约 `components["schemas"]`） ———

export type LoginInput = SchemaOf<"LoginBody">
export type BootstrapInput = SchemaOf<"BootstrapBody">
export type PasswordChangeInput = SchemaOf<"PasswordChangeBody">
export type ConfigDraftInput = SchemaOf<"DraftBody">
export type ConfigApplyInput = SchemaOf<"ApplyBody">
export type ConfigRollbackInput = SchemaOf<"RollbackBody">
export type RulesImportInput = SchemaOf<"ImportBody">
export type RulesDeleteInput = SchemaOf<"DeleteBody">

/**
 * `POST /config/validate`：契约里 `content`、`revision` 都允许为空，但 UI 的语义是
 * 二选一；用 `Required<Pick<...>>` 把这条语义留住，字段仍来自生成类型。
 */
export type ConfigValidateInput =
  | Required<Pick<SchemaOf<"ValidateBody">, "content">>
  | Required<Pick<SchemaOf<"ValidateBody">, "revision">>
