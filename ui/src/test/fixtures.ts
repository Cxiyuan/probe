import type { SessionResponse, SettingsResponse } from "@/api/types"

export const anonymousSession: SessionResponse = {
  authenticated: false,
  username: null,
  csrf_token: null,
  expires_at: null,
  phase: "P0",
}

/**
 * 组件测试用最小但完整的设置负载：
 * 一项已开放（改口令）、一项未开放（改探针配置），用于断言能力矩阵标识。
 */
export const settingsFixture: SettingsResponse = {
  generated_at_ms: 1_766_000_000_000,
  bff: {
    version: "0.0.0-test",
    phase: "P0",
    contract: "ui/v1",
    uptime_s: 3600,
    host: "127.0.0.1",
    port: 8080,
    db_path: "/tmp/manger.db",
  },
  probe: {
    base_url: "http://127.0.0.1:8787",
    unit: "probe.service",
    api_scope: "loopback-only",
    probe_auth: "none",
  },
  security: {
    admin_username: "admin",
    cookie_name: "probe_ui_session",
    cookie_secure: false,
    session_ttl_s: 28800,
    min_password_len: 12,
    password_initialized: true,
    active_sessions: 1,
  },
  sampler: {
    enabled: true,
    interval_s: 5,
    retention_s: 3600,
    persist_retention_s: 86_400,
    samples: 720,
    persisted_samples: 7140,
    persist_errors: 0,
  },
  logs: {
    source: "journald",
    unit: "probe.service",
    limit_max: 500,
    query_max_len: 128,
  },
  capabilities: [
    {
      id: "change_password",
      available: true,
      path: "/api/ui/v1/settings/password",
      requires: null,
    },
    {
      id: "edit_config",
      available: false,
      path: null,
      requires: "probe --check-config + root helper (P1)",
    },
  ],
}
