/**
 * 前端消费的 BFF 类型（T-50：契约唯一来源是生成 schema）。
 *
 * - 请求体：直接取生成契约的 `components["schemas"]`（`SchemaOf<...>`），BFF 改字段
 *   会让调用点编译失败；
 * - 响应体：`SchemaOr<operation, UI 侧投影>`。BFF 目前没有为任何端点声明
 *   `response_model`，生成类型里所有 2xx 响应都没有字段（`{[key: string]: unknown}`
 *   或 `unknown`），所以现在回落到下面的「投影」；一旦 BFF 补上模型就自动改用生成类型，字段差异会立刻
 *   在 typecheck 里暴露，而不是静默漂移。投影只是为了这段过渡期存在，不要往里加
 *   契约里没有的字段。
 * - 错误封套：`errors.py` 冻结的 `{"error": {...}}`，OpenAPI 里没有对应 schema
 *   （只有 422 的 `HTTPValidationError`），只能手写。
 *
 * 路径与端点名的派生见 `./contract`（`ApiPath`、`OpOk`、`SchemaOf`…）。
 */
import type { SchemaOf, SchemaOr } from "./contract"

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

/** UI 侧投影：`GET /auth/session`（BFF 返回裸 dict）。 */
export interface SessionProjection {
  authenticated: boolean
  username: string | null
  csrf_token: string | null
  expires_at: number | null
  phase: string
}

export type SessionResponse = SchemaOr<
  "session_info_api_ui_v1_auth_session_get",
  SessionProjection
>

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

export interface SystemUnit {
  unit: string
  active_state: string
  sub_state: string
  main_pid: number
  restarts: number
  exec_main_start: string
}

export interface SystemProcess {
  pid: number
  state: string
  threads: number
  rss_bytes: number
}

export interface SystemState {
  unit: SystemUnit | null
  process: SystemProcess | null
  degraded: boolean
}

export interface SamplerState {
  interval_s: number
  retention_s: number
  samples: number
  errors: number
  last_ts_ms: number | null
  persist_retention_s: number
  persist_errors: number
}

export interface ProbeErrorInfo {
  code: string
  message: string
  upstream_status?: number
}

/** UI 侧投影：`GET /overview`。 */
export interface OverviewProjection {
  generated_at_ms: number
  cached: boolean
  bff: {
    version: string
    phase: string
    contract: string
    uptime_s: number
  }
  probe: {
    available: boolean
    base_url: string
    unit: string
    health: HealthPayload | null
    engines: EnginesPayload | null
    stats: StatsPayload | null
    error: ProbeErrorInfo | null
  }
  system: SystemState
  sampler: SamplerState
}

export type OverviewResponse = SchemaOr<
  "overview_api_ui_v1_overview_get",
  OverviewProjection
>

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

/** UI 侧投影：`GET /config/draft` 与 `PUT /config/draft` 的响应。 */
export interface ConfigDraftProjection {
  revision: string
  sha256: string
  size: number
  created_at: string | number
  content: string
}

export type ConfigDraft = SchemaOr<
  "read_draft_api_ui_v1_config_draft_get",
  ConfigDraftProjection
>

/** UI 侧投影：`POST /config/validate`。 */
export interface ConfigValidationProjection {
  revision: string
  valid: boolean
  exit_code: number
  stderr_tail: string
}

export type ConfigValidationResult = SchemaOr<
  "validate_config_api_ui_v1_config_validate_post",
  ConfigValidationProjection
>

/** UI 侧投影：`POST /config/apply` 与 `POST /config/revisions/{revision}/rollback`。 */
export interface ConfigApplyProjection {
  path: string
  revision: string
  previous_revision: string | null
  backup: string | null
  restarted: boolean
  draft_revision: string | null
  rolled_back_from?: string
}

export type ConfigApplyResult = SchemaOr<
  "apply_config_api_ui_v1_config_apply_post",
  ConfigApplyProjection
>

export interface ConfigRevision {
  revision: string
  size: number
  created_at: string | number
}

/** UI 侧投影：`GET /config/revisions`。 */
export interface ConfigRevisionsProjection {
  revisions: ConfigRevision[]
  active: string | null
}

export type ConfigRevisionsResponse = SchemaOr<
  "list_revisions_api_ui_v1_config_revisions_get",
  ConfigRevisionsProjection
>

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
