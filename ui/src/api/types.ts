export interface ApiErrorEnvelope {
  error: {
    code: string
    message: string
    detail?: unknown
  }
}

export interface SessionResponse {
  authenticated: boolean
  username: string | null
  csrf_token: string | null
  expires_at: number | null
  phase: string
}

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

export interface OverviewResponse {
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

export interface HistoryResponse {
  window_s: number
  requested: string
  retention_s: number
  interval_s: number
  source: "sqlite" | "memory"
  count: number
  samples: StatsSample[]
}

export interface Rule {
  id: number
  src_ip: string
  dst_ip: string
  dst_port: number | string
  proto: string
  created_at?: string
  updated_at?: string
}

export interface RulesResponse {
  rules: Rule[]
  count: number
}

export interface RuleFilters {
  src_ip: string
  dst_ip: string
  proto: string
}

export interface ExportDocument {
  schema: string
  exported_at: string
  count: number
  rules: Rule[]
}

export interface ImportResult {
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

export interface LogEntry {
  ts: string
  level: string
  unit: string
  message: string
}

export interface LogsResponse {
  unit: string
  source: string
  q: string | null
  count: number
  entries: LogEntry[]
}

export interface Capability {
  id: string
  available: boolean
  path: string | null
  requires: string | null
}

export interface SettingsResponse {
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

export interface PasswordChangeResponse {
  authenticated: boolean
  username: string | null
  csrf_token: string | null
  expires_at: number | null
  sessions_revoked: number
}

export type RuleInput = Pick<Rule, "src_ip" | "dst_ip" | "dst_port" | "proto">

// 配置管理（BFF /api/ui/v1/config*，写操作经 root helper）。
export interface EffectiveConfigResponse {
  config: unknown
  redacted: boolean
  auth_enabled: boolean
}

export interface ConfigDraft {
  revision: string
  sha256: string
  size: number
  created_at: string | number
  content: string
}

export interface ConfigValidationResult {
  revision: string
  valid: boolean
  exit_code: number
  stderr_tail: string
}

export interface ConfigApplyResult {
  path: string
  revision: string
  previous_revision: string | null
  backup: string | null
  restarted: boolean
  draft_revision: string | null
  rolled_back_from?: string
}

export interface ConfigRevision {
  revision: string
  size: number
  created_at: string | number
}

export interface ConfigRevisionsResponse {
  revisions: ConfigRevision[]
  active: string | null
}

export interface SystemRestartResponse {
  unit: string
  exit_code: number
  stderr_tail: string
}
