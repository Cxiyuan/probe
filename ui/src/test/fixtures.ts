import type {
  ConfigDraft,
  ConfigRevision,
  EffectiveConfigResponse,
  SessionResponse,
  SettingsResponse,
} from "@/api/types"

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
    // W20 契约：`SettingsLogs` 多了 SSE 名额的观测值。
    stream_max: 8,
    active_streams: 0,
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

// 配置页：能力全开（W5 契约里 edit/apply/restart 都 available=true）。
export const configSettingsFixture: SettingsResponse = {
  ...settingsFixture,
  capabilities: [
    {
      id: "edit_config",
      available: true,
      path: "/api/ui/v1/config/draft",
      requires: null,
    },
    {
      id: "apply_config",
      available: true,
      path: "/api/ui/v1/config/apply",
      requires: null,
    },
    {
      id: "restart_probe",
      available: true,
      path: "/api/ui/v1/system/restart",
      requires: null,
    },
  ],
}

const configDocument = {
  schema: "probe.config/v1",
  capture: { interface: "eth1", snaplen: 131072, promisc: true },
  engines: [{ name: "zeek", enabled: true, veth: "zeek-out" }],
}

export const configTemplateFixture: EffectiveConfigResponse = {
  config: {
    ...configDocument,
    capture: { ...configDocument.capture, snaplen: 262144 },
  },
  redacted: true,
  auth_enabled: true,
}

export const configDraftFixture: ConfigDraft = {
  revision: "1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f809",
  sha256: "1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f809",
  size: 168,
  // 契约里 `DraftResponse.created_at` 是 epoch 毫秒（历史版本才是 ISO 字符串）。
  created_at: 1_798_192_800_000,
  content: JSON.stringify(configDocument, null, 2),
}

export const activeRevisionFixture: ConfigRevision = {
  revision: "9f2c4e7a1b3d5c6e8f0a2b4c6d8e0f1a3b5c7d9e1f2a4b6c8d0e2f4a6b8c0d9e",
  size: 512,
  created_at: "2026-12-20T08:00:00Z",
}
