import { http, HttpResponse } from "msw"
import { setupWorker } from "msw/browser"

import type {
  HistoryResponse,
  LogEntry,
  LogsResponse,
  OverviewResponse,
  Rule,
  RuleInput,
  RulesResponse,
  SessionResponse,
  SettingsResponse,
  StatsSample,
} from "@/api/types"

const API = "/api/ui/v1"

const counter = (packets: number, bytes: number) => ({ packets, bytes })

const session: SessionResponse = {
  authenticated: true,
  username: "admin",
  csrf_token: "mock-csrf-token",
  expires_at: Math.floor(Date.now() / 1000) + 3600,
  phase: "P0",
}

// mock 登录态放在 localStorage 里，让 e2e 能在页面加载前用 initScript 置成匿名：
// - 键不存在（默认）：已登录，`VITE_MOCK=1 npm run dev` 的人工预览体验不变；
// - "0"：匿名，`/auth/session` 返回 authenticated:false，访问 `/` 会被守卫送到 /login；
// - 登录/初始化写入 "1"，登出写回 "0"（真实 BFF 里这是 HttpOnly Cookie 的语义）。
const AUTH_STORAGE_KEY = "probe-ui-mock-auth"
// 只为了让 e2e 有一条稳定的失败路径：口令短于真实 BFF 的最小长度时返回 401。
const MIN_PASSWORD_LEN = 12

function authStorage(): Storage | null {
  try {
    return window.localStorage
  } catch {
    return null
  }
}

function isAuthenticated(): boolean {
  return authStorage()?.getItem(AUTH_STORAGE_KEY) !== "0"
}

function setAuthenticated(value: boolean): void {
  authStorage()?.setItem(AUTH_STORAGE_KEY, value ? "1" : "0")
}

function sessionPayload(authenticated: boolean): SessionResponse {
  if (authenticated) {
    return { ...session, authenticated: true }
  }
  return {
    authenticated: false,
    username: null,
    csrf_token: null,
    expires_at: null,
    phase: session.phase,
  }
}

// `?mock=offline` 用来断言概览的离线态；页面 URL 在 mock 所在的浏览器上下文里可读。
function pageMockMode(): string {
  if (typeof window === "undefined") {
    return ""
  }
  return new URLSearchParams(window.location.search).get("mock") ?? ""
}

function overview(): OverviewResponse {
  const now = Date.now()
  const uptime = 42_300_000
  return {
    generated_at_ms: now,
    cached: false,
    bff: {
      version: "0.0.0-dev+mock",
      phase: "P0",
      contract: "ui/v1",
      uptime_s: 3600,
    },
    probe: {
      available: true,
      base_url: "http://127.0.0.1:8787",
      unit: "probe.service",
      health: {
        status: "ok",
        version: "v1.1.2-mock",
        contract: "contract-v1.4.0",
        uptime_ms: uptime,
      },
      engines: {
        checked_at_ms: now,
        engines: [
          {
            engine: "zeek",
            veth: "zeek-out",
            peer: "zeek-in",
            state: "available",
            available: true,
            detail: "link up",
            effective_mtu: 1500,
            mtu_errors: 0,
          },
        ],
      },
      stats: {
        uptime_ms: uptime,
        captured: counter(12_884_901, 8_120_445_120),
        matched: counter(11_902_441, 7_540_223_001),
        filtered_out: counter(982_460, 580_222_119),
        accepted: counter(11_902_441, 7_540_223_001),
        queue_drops: counter(128, 81_920),
        all_down_drops: counter(12, 7_680),
        rates: {
          captured: {
            last_1s: counter(18_420, 11_468_800),
            last_5s: counter(92_100, 57_344_000),
            last_60s: counter(1_105_200, 688_128_000),
          },
        },
        engines: [
          {
            engine: "zeek",
            sent: counter(11_902_441, 7_540_223_001),
            send_errors: counter(3, 1_920),
            mtu_errors: counter(0, 0),
            unavailable_drops: counter(0, 0),
            rates: {
              last_1s: counter(18_400, 11_468_000),
              last_5s: counter(92_000, 57_340_000),
              last_60s: counter(1_104_000, 688_000_000),
            },
          },
        ],
      },
      error: null,
    },
    system: {
      unit: {
        unit: "probe.service",
        active_state: "active",
        sub_state: "running",
        main_pid: 812,
        restarts: 2,
        exec_main_start: "Thu 2026-12-24 20:00:00 UTC",
      },
      process: {
        pid: 812,
        state: "S",
        threads: 6,
        rss_bytes: 48_234_496,
      },
      degraded: false,
    },
    sampler: {
      interval_s: 5,
      retention_s: 3600,
      samples: 720,
      errors: 0,
      last_ts_ms: now - 1200,
      persist_retention_s: 86_400,
      persist_errors: 0,
    },
  }
}

function history(): HistoryResponse {
  const now = Date.now()
  const samples: StatsSample[] = []
  for (let index = 179; index >= 0; index -= 1) {
    const ts = now - index * 5_000
    const wave =
      Math.sin((ts / 5_000) * 0.25) * 1_800 + Math.sin(ts / 47_000) * 900
    const pps = Math.round(17_500 + wave)
    samples.push({
      ts_ms: ts,
      uptime_ms: 42_300_000 - index * 5_000,
      captured_packets: 12_884_901 - index * 18_420,
      captured_bytes: 8_120_445_120 - index * 11_468_800,
      matched_packets: 11_902_441 - index * 18_000,
      filtered_out_packets: 982_460 - index * 420,
      accepted_packets: 11_902_441 - index * 18_000,
      queue_drops: 128,
      all_down_drops: 12,
      captured_pps_1s: Math.max(0, pps),
      engine: "zeek",
      engine_state: "available",
      engine_sent_packets: 11_902_441 - index * 18_000,
      engine_send_errors: 3,
      engine_mtu_errors: 0,
    })
  }
  return {
    window_s: 900,
    requested: "15m",
    retention_s: 86_400,
    interval_s: 5,
    source: "sqlite",
    count: samples.length,
    samples,
  }
}

let nextRuleId = 4
const rules: Rule[] = [
  {
    id: 1,
    src_ip: "any",
    dst_ip: "198.51.100.10",
    dst_port: 443,
    proto: "tcp",
    created_at: "2026-12-20T08:00:00Z",
    updated_at: "2026-12-24T09:12:00Z",
  },
  {
    id: 2,
    src_ip: "192.0.2.0/24",
    dst_ip: "any",
    dst_port: 53,
    proto: "udp",
    created_at: "2026-12-21T10:30:00Z",
    updated_at: "2026-12-21T10:30:00Z",
  },
  {
    id: 3,
    src_ip: "any",
    dst_ip: "203.0.113.55",
    dst_port: "any",
    proto: "any",
    created_at: "2026-12-23T15:45:00Z",
    updated_at: "2026-12-23T15:45:00Z",
  },
]

const LOG_ENTRIES: LogEntry[] = [
  ["info", "probe.service", "probe started (contract-v1.4.0)"],
  ["info", "probe.service", "capture interface eth1 up, promisc on"],
  ["notice", "probe.service", "rule snapshot loaded: 3 rules"],
  ["info", "probe.service", "engine zeek available, veth zeek-out/zeek-in"],
  ["warning", "probe.service", "queue depth above 60%, dropping oldest"],
  ["info", "probe.service", "stats sampler tick 720"],
  ["err", "probe.service", "send error: EMSGSIZE (mtu window)"],
  ["warning", "probe.service", "mtu mismatch hint: offload may be enabled"],
  ["notice", "probe.service", "filter reloaded after rule create #4"],
  ["info", "probe.service", "healthz ok, uptime 11h45m"],
  ["debug", "probe.service", "dispatch loop wakeup (timer)"],
  ["warning", "probe.service", "journald read degraded: permission"],
].map(([level, unit, message], index) => ({
  ts: new Date(Date.now() - (12 - index) * 60_000).toISOString(),
  level,
  unit,
  message,
}))

function settingsPayload(): SettingsResponse {
  return {
    generated_at_ms: Date.now(),
    bff: {
      version: "0.0.0-dev+mock",
      phase: "P0",
      contract: "ui/v1",
      uptime_s: 3600,
      host: "127.0.0.1",
      port: 8080,
      db_path: "/var/lib/probe-ui/manger.db",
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
      {
        id: "apply_config",
        available: false,
        path: null,
        requires: "root helper /run/probe-helper.sock (P1)",
      },
      {
        id: "restart_probe",
        available: false,
        path: null,
        requires: "root helper /run/probe-helper.sock (P1)",
      },
      {
        id: "engine_check",
        available: false,
        path: null,
        requires: "probe POST /api/v1/engines/zeek/check (P1)",
      },
      {
        id: "pcap_diagnostics",
        available: false,
        path: null,
        requires: "probe limited capture session (P2)",
      },
    ],
  }
}

function offlineOverview(): OverviewResponse {
  const base = overview()
  return {
    ...base,
    probe: {
      ...base.probe,
      available: false,
      health: null,
      engines: null,
      stats: null,
      error: {
        code: "probe_unreachable",
        message: "mock 离线态（?mock=offline）",
      },
    },
    system: { unit: null, process: null, degraded: true },
  }
}

function parseBody<T>(request: Request): Promise<T> {
  return request.json() as Promise<T>
}

export const worker = setupWorker(
  http.get(`${API}/auth/session`, () =>
    HttpResponse.json(sessionPayload(isAuthenticated()))
  ),
  http.post(`${API}/auth/login`, async ({ request }) => {
    const body = await parseBody<{ password?: string }>(request)
    const password = body.password ?? ""
    if (!password.trim()) {
      return HttpResponse.json(
        { error: { code: "invalid_password", message: "请输入口令" } },
        { status: 400 }
      )
    }
    if (password.length < MIN_PASSWORD_LEN) {
      return HttpResponse.json(
        {
          error: {
            code: "invalid_credentials",
            message: `口令不正确（mock 要求至少 ${MIN_PASSWORD_LEN} 位）`,
          },
        },
        { status: 401 }
      )
    }
    setAuthenticated(true)
    return HttpResponse.json(sessionPayload(true))
  }),
  http.post(`${API}/auth/bootstrap`, () => {
    setAuthenticated(true)
    return HttpResponse.json(sessionPayload(true))
  }),
  http.post(`${API}/auth/logout`, () => {
    setAuthenticated(false)
    return HttpResponse.json(sessionPayload(false))
  }),
  http.get(`${API}/overview`, () =>
    HttpResponse.json(
      pageMockMode() === "offline" ? offlineOverview() : overview()
    )
  ),
  http.get(`${API}/stats/history`, () => {
    if (pageMockMode() === "offline") {
      return HttpResponse.json<HistoryResponse>({
        window_s: 900,
        requested: "15m",
        retention_s: 86_400,
        interval_s: 5,
        source: "memory",
        count: 0,
        samples: [],
      })
    }
    return HttpResponse.json(history())
  }),
  http.get(`${API}/rules/export`, () =>
    HttpResponse.json({
      schema: "probe.rules/v1",
      exported_at: new Date().toISOString(),
      count: rules.length,
      rules,
    })
  ),
  http.post(`${API}/rules/delete`, async ({ request }) => {
    const body = await parseBody<{ ids: number[] }>(request)
    let deleted = 0
    for (const id of body.ids) {
      const index = rules.findIndex((rule) => rule.id === id)
      if (index >= 0) {
        rules.splice(index, 1)
        deleted += 1
      }
    }
    return HttpResponse.json({ deleted })
  }),
  http.post(`${API}/rules/import`, async ({ request }) => {
    const body = await parseBody<{ rules: RuleInput[]; dry_run: boolean }>(
      request
    )
    if (body.dry_run) {
      return HttpResponse.json({
        dry_run: true,
        count: body.rules.length,
        results: body.rules.map((_, index) => ({ index, ok: true })),
      })
    }
    let created = 0
    const results = body.rules.map((item, index) => {
      if (!item.proto || !item.src_ip) {
        return {
          index,
          ok: false,
          error: { code: "invalid_import", message: "缺少字段" },
        }
      }
      const rule: Rule = {
        id: nextRuleId,
        ...item,
        created_at: new Date().toISOString(),
        updated_at: new Date().toISOString(),
      }
      nextRuleId += 1
      rules.push(rule)
      created += 1
      return { index, ok: true, rule }
    })
    return HttpResponse.json({
      dry_run: false,
      created,
      failed: results.length - created,
      results,
    })
  }),
  http.get(`${API}/rules`, ({ request }) => {
    const url = new URL(request.url)
    const proto = url.searchParams.get("proto")
    const src = url.searchParams.get("src_ip")
    const dst = url.searchParams.get("dst_ip")
    const filtered = rules.filter(
      (rule) =>
        (!proto || rule.proto === proto) &&
        (!src || rule.src_ip === src) &&
        (!dst || rule.dst_ip === dst)
    )
    return HttpResponse.json<RulesResponse>({
      rules: filtered,
      count: filtered.length,
    })
  }),
  http.post(`${API}/rules`, async ({ request }) => {
    const body = await parseBody<RuleInput>(request)
    const rule: Rule = {
      id: nextRuleId,
      ...body,
      created_at: new Date().toISOString(),
      updated_at: new Date().toISOString(),
    }
    nextRuleId += 1
    rules.push(rule)
    return HttpResponse.json({ rule }, { status: 201 })
  }),
  http.put(`${API}/rules/:id`, async ({ request, params }) => {
    const id = Number(params.id)
    const body = await parseBody<RuleInput>(request)
    const index = rules.findIndex((rule) => rule.id === id)
    if (index < 0) {
      return HttpResponse.json(
        { error: { code: "not_found", message: "rule does not exist" } },
        { status: 404 }
      )
    }
    const rule: Rule = {
      ...rules[index],
      ...body,
      updated_at: new Date().toISOString(),
    }
    rules[index] = rule
    return HttpResponse.json({ rule })
  }),
  http.delete(`${API}/rules/:id`, ({ params }) => {
    const id = Number(params.id)
    const index = rules.findIndex((rule) => rule.id === id)
    if (index < 0) {
      return HttpResponse.json(
        { error: { code: "not_found", message: "rule does not exist" } },
        { status: 404 }
      )
    }
    rules.splice(index, 1)
    return HttpResponse.json({ deleted: 1 })
  }),
  http.get(`${API}/logs`, ({ request }) => {
    const url = new URL(request.url)
    const limit = Number(url.searchParams.get("limit") ?? "100")
    const level = url.searchParams.get("level")
    const q = url.searchParams.get("q")?.toLowerCase() ?? ""
    const ranks = [
      "emerg",
      "alert",
      "crit",
      "err",
      "warning",
      "notice",
      "info",
      "debug",
    ]
    const minRank = level ? ranks.indexOf(level) : -1
    const entries = LOG_ENTRIES.filter((entry) => {
      const rank = ranks.indexOf(entry.level)
      return (
        (minRank < 0 || rank <= minRank) &&
        (!q ||
          entry.message.toLowerCase().includes(q) ||
          entry.unit.toLowerCase().includes(q))
      )
    }).slice(-limit)
    return HttpResponse.json<LogsResponse>({
      unit: "probe.service",
      source: "journald",
      q: q || null,
      count: entries.length,
      entries,
    })
  }),
  http.get(`${API}/settings`, () => HttpResponse.json(settingsPayload())),
  http.post(`${API}/settings/password`, () => {
    setAuthenticated(true)
    return HttpResponse.json({
      ...sessionPayload(true),
      csrf_token: "mock-csrf-token-rotated",
      sessions_revoked: 1,
    })
  })
)
