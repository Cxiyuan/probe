/**
 * 前端消费的 BFF 类型（T-50 / W16：契约唯一来源是生成 schema）。
 *
 * - 请求体：直接取生成契约的 `components["schemas"]`（`SchemaOf<...>`），BFF 改字段
 *   会让调用点编译失败；
 * - 响应体（已建模端点）：BFF 声明了 `response_model` 的端点直接派生
 *   `OpOk<operation>` —— `/auth/*`、`/overview`、`/config/draft|validate|apply|
 *   revisions|rollback`。这些端点没有 UI 侧投影，字段改名/改类型会立刻在 typecheck
 *   里暴露。
 * - 响应体（未建模端点）：`/settings`、`/rules*`、`/logs`、`/stats/history`、
 *   `GET /config`、`/system/restart` 的 2xx 仍是自由 dict（`unknown` 或
 *   `{[key: string]: unknown}`），继续用 `SchemaOr<operation, UI 侧投影>` 回落到下面
 *   的手写投影；BFF 补模型后 `SchemaOr` 会自动切到生成类型，投影随之作废。
 * - 错误封套：`errors.py` 冻结的 `{"error": {...}}`，OpenAPI 里没有对应 schema
 *   （只有 422 的 `HTTPValidationError`），只能手写。
 *
 * 路径与端点名的派生见 `./contract`（`ApiPath`、`OpOk`、`SchemaOf`…）。
 */
import type { OpOk, SchemaOf, SchemaOr } from "./contract"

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
export type BootstrapResponse =
  OpOk<"bootstrap_api_ui_v1_auth_bootstrap_post">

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

// ——— 概览 ———

/**
 * 探针子对象视图：契约里 `OverviewResponse.probe` 的 `health`/`engines`/`stats`/
 * `error` 仍是 `{[key: string]: unknown}`（BFF 还没给这几块建模），概览页用这些视图
 * 读取已知字段。等 BFF 补上子模型，页面改为直接读生成类型并删掉这里。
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

export interface StatsSample {
  ts_ms: number
  uptime_ms: number
  captured_packets: number
  captured_bytes: number
  matched_packets: number
  filtered_out_packets: number
  accepted_packets: number
  queue_drops: number
  all_down_drops: number
  captured_pps_1s: number
  engine: string
  engine_state: string
  engine_sent_packets: number
  engine_send_errors: number
  engine_mtu_errors: number
}

/** UI 侧投影：`GET /stats/history`。 */
export interface HistoryProjection {
  window_s: number
  requested: string
  retention_s: number
  interval_s: number
  source: "sqlite" | "memory"
  count: number
  samples: StatsSample[]
}

export type HistoryResponse = SchemaOr<
  "stats_history_api_ui_v1_stats_history_get",
  HistoryProjection
>

// ——— 规则 ———

/**
 * 单条规则。契约里没有规则模型：`GET /rules` 的响应是裸 dict，`POST /rules`、
 * `PUT /rules/{rule_id}` 的请求体也是裸 dict，所以这条只能手写。BFF 补
 * `RuleOut`/`RuleBody` 后应改为 `SchemaOf<...>`。
 */
export interface Rule {
  id: number
  src_ip: string
  dst_ip: string
  dst_port: number | string
  proto: string
  created_at?: string
  updated_at?: string
}

/** UI 侧投影：`GET /rules`。 */
export interface RulesProjection {
  rules: Rule[]
  count: number
}

export type RulesResponse = SchemaOr<
  "list_rules_api_ui_v1_rules_get",
  RulesProjection
>

export interface RuleFilters {
  src_ip: string
  dst_ip: string
  proto: string
}

/** UI 侧投影：`GET /rules/export`。 */
export interface ExportProjection {
  schema: string
  exported_at: string
  count: number
  rules: Rule[]
}

export type ExportDocument = SchemaOr<
  "export_rules_api_ui_v1_rules_export_get",
  ExportProjection
>

/** UI 侧投影：`POST /rules/import`。 */
export interface ImportProjection {
  dry_run: boolean
  count?: number
  created?: number
  failed?: number
  results?: Array<{
    index: number
    ok: boolean
    rule?: Rule
    error?: { code: string; message: string }
  }>
}

export type ImportResult = SchemaOr<
  "import_rules_api_ui_v1_rules_import_post",
  ImportProjection
>

/**
 * 规则写请求体：规则端点在契约里是裸 dict（没有 schema），只能从 `Rule` 取可写字段。
 */
export type RuleInput = Pick<Rule, "src_ip" | "dst_ip" | "dst_port" | "proto">

// ——— 日志 ———

export interface LogEntry {
  ts: string
  level: string
  unit: string
  message: string
}

/** UI 侧投影：`GET /logs`。 */
export interface LogsProjection {
  unit: string
  source: string
  q: string | null
  count: number
  entries: LogEntry[]
}

export type LogsResponse = SchemaOr<"logs_api_ui_v1_logs_get", LogsProjection>

// ——— 设置 ———

export interface Capability {
  id: string
  available: boolean
  path: string | null
  requires: string | null
}

/** UI 侧投影：`GET /settings`。 */
export interface SettingsProjection {
  generated_at_ms: number
  bff: {
    version: string
    phase: string
    contract: string
    uptime_s: number
    host: string
    port: number
    db_path: string
  }
  probe: {
    base_url: string
    unit: string
    api_scope: string
    probe_auth: string
  }
  security: {
    admin_username: string
    cookie_name: string
    cookie_secure: boolean
    session_ttl_s: number
    min_password_len: number
    password_initialized: boolean
    active_sessions: number
  }
  sampler: {
    enabled: boolean
    interval_s: number
    retention_s: number
    persist_retention_s: number
    samples: number
    persisted_samples: number
    persist_errors: number
  }
  logs: {
    source: string
    unit: string
    limit_max: number
    query_max_len: number
  }
  capabilities: Capability[]
}

export type SettingsResponse = SchemaOr<
  "read_settings_api_ui_v1_settings_get",
  SettingsProjection
>

// ——— 配置管理（BFF /api/ui/v1/config*，写操作经 root helper） ———

/** UI 侧投影：`GET /config`（有效配置，凭据已脱敏）。 */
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
export type ConfigApplyResult =
  OpOk<"apply_config_api_ui_v1_config_apply_post">

/** `POST /config/revisions/{revision}/rollback` 的响应（多一个 `rolled_back_from`）。 */
export type ConfigRollbackResult =
  OpOk<"rollback_config_api_ui_v1_config_revisions__revision__rollback_post">

/** 历史版本条目：契约里的 `RevisionEntry`（`GET /config/revisions` 的数组元素）。 */
export type ConfigRevision = SchemaOf<"RevisionEntry">

/** `GET /config/revisions`：备份列表（新→旧）+ 当前生效 revision。 */
export type ConfigRevisionsResponse =
  OpOk<"list_revisions_api_ui_v1_config_revisions_get">

/** UI 侧投影：`POST /system/restart`。 */
export interface SystemRestartProjection {
  unit: string
  exit_code: number
  stderr_tail: string
}

export type SystemRestartResponse = SchemaOr<
  "restart_probe_api_ui_v1_system_restart_post",
  SystemRestartProjection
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
