import { http, HttpResponse } from "msw"
import { setupWorker } from "msw/browser"

import type {
  HistoryResponse,
  OverviewResponse,
  SessionResponse,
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

export const worker = setupWorker(
  http.get(`${API}/auth/session`, () => HttpResponse.json(session)),
  http.post(`${API}/auth/login`, () => HttpResponse.json(session)),
  http.post(`${API}/auth/bootstrap`, () => HttpResponse.json(session)),
  http.post(`${API}/auth/logout`, () =>
    HttpResponse.json({
      authenticated: false,
      username: null,
      csrf_token: null,
      expires_at: null,
    })
  ),
  http.get(`${API}/overview`, () => HttpResponse.json(overview())),
  http.get(`${API}/stats/history`, () => HttpResponse.json(history()))
)
