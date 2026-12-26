import { describe, expect, it } from "vitest"

import {
  buildAuditPath,
  auditSinceMs,
  DEFAULT_AUDIT_FILTERS,
} from "@/api/audit"

/**
 * 游标/时间窗的纯逻辑：`since_ms` 在请求时计算（不进 queryKey，否则自激刷新），
 * 翻页把 `next_cursor` 原样回传成 `before_ts_ms` + `before_id`（BFF 要求成对给）。
 */
describe("审计查询参数", () => {
  const now = 1_766_000_000_000

  it("时间窗换算成 since_ms，all 不传", () => {
    expect(auditSinceMs("15m", now)).toBe(now - 15 * 60_000)
    expect(auditSinceMs("1h", now)).toBe(now - 3_600_000)
    expect(auditSinceMs("24h", now)).toBe(now - 86_400_000)
    expect(auditSinceMs("all", now)).toBeNull()
  })

  it("默认参数包含 limit 与 24h 窗口，空筛选不落成空参数", () => {
    const path = buildAuditPath(DEFAULT_AUDIT_FILTERS, null, now)
    const params = new URLSearchParams(path.split("?")[1])
    expect(path.startsWith("/audit?")).toBe(true)
    expect(params.get("limit")).toBe("50")
    expect(params.get("since_ms")).toBe(String(now - 86_400_000))
    expect(params.get("action")).toBeNull()
    expect(params.get("result")).toBeNull()
    expect(params.get("before_ts_ms")).toBeNull()
    expect(params.get("before_id")).toBeNull()
  })

  it("action 去空白、result 直传，游标拆成 before_ts_ms/before_id", () => {
    const path = buildAuditPath(
      {
        limit: 200,
        action: "  config.apply  ",
        result: "denied",
        since: "all",
      },
      { ts_ms: 1_765_999_000_000, id: 42 },
      now
    )
    const params = new URLSearchParams(path.split("?")[1])
    expect(params.get("limit")).toBe("200")
    expect(params.get("action")).toBe("config.apply")
    expect(params.get("result")).toBe("denied")
    expect(params.get("since_ms")).toBeNull()
    expect(params.get("before_ts_ms")).toBe("1765999000000")
    expect(params.get("before_id")).toBe("42")
  })
})
