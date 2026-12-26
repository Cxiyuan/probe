import { useInfiniteQuery } from "@tanstack/react-query"

import { apiFetch } from "./client"
import type { AuditCursor, AuditListResponse } from "./types"

/**
 * `GET /audit`（T-43）：BFF 只记**已登记写操作**的留痕，按 `(ts_ms, id)` 倒序。
 *
 * 翻页是逆向游标：上页的 `next_cursor` 原样回传给 `before_ts_ms` + `before_id`
 * （BFF 要求两者同时给）。所以页面用 `useInfiniteQuery` 累积 “更早” 的页，
 * 而不是用 offset —— 审计表持续增长，offset 分页会漏行/重复。
 */

/** BFF 的结果分类：2xx/3xx=ok、401/403=denied、其余 4xx=failed、5xx=error。 */
export type AuditResult = "ok" | "denied" | "failed" | "error"

export const AUDIT_RESULTS: AuditResult[] = ["ok", "denied", "failed", "error"]

/** 时间窗：与 `since_ms` 的换算集中在一处，页面只选标签。 */
export type AuditSince = "15m" | "1h" | "24h" | "all"

export const AUDIT_SINCE_ITEMS: { label: string; value: AuditSince }[] = [
  { label: "最近 15 分钟", value: "15m" },
  { label: "最近 1 小时", value: "1h" },
  { label: "最近 24 小时", value: "24h" },
  { label: "全部时间", value: "all" },
]

const SINCE_MS: Record<Exclude<AuditSince, "all">, number> = {
  "15m": 15 * 60_000,
  "1h": 60 * 60_000,
  "24h": 24 * 60 * 60_000,
}

/** 时间窗 → `since_ms`（`all` 为 null，表示不传这个参数）。 */
export function auditSinceMs(
  since: AuditSince,
  now: number = Date.now()
): number | null {
  return since === "all" ? null : now - SINCE_MS[since]
}

export interface AuditFilters {
  /** BFF 允许 1..500。 */
  limit: number
  /** 精确匹配的 action（BFF 只接受 1..64 字符）；空串表示不过滤。 */
  action: string
  result: AuditResult | ""
  since: AuditSince
}

export const DEFAULT_AUDIT_FILTERS: AuditFilters = {
  limit: 50,
  action: "",
  result: "",
  since: "24h",
}

export const auditQueryKey = ["audit"] as const

/**
 * 拼查询串。`since_ms` 在**请求时**才计算：把它放进 queryKey 会让每次渲染都换
 * key（时间在走），变成自激刷新循环；时间窗标签（`since`）已经进了 key。
 */
export function buildAuditPath(
  filters: AuditFilters,
  cursor: AuditCursor | null,
  now: number = Date.now()
): `/audit?${string}` {
  const params = new URLSearchParams()
  params.set("limit", String(filters.limit))
  const action = filters.action.trim()
  if (action) {
    params.set("action", action)
  }
  if (filters.result) {
    params.set("result", filters.result)
  }
  const since = auditSinceMs(filters.since, now)
  if (since !== null) {
    params.set("since_ms", String(since))
  }
  if (cursor) {
    params.set("before_ts_ms", String(cursor.ts_ms))
    params.set("before_id", String(cursor.id))
  }
  return `/audit?${params.toString()}`
}

/** 审计列表：第一页 + “加载更多”累积更早的页，页面只在 `has_more` 时给按钮。 */
export function useAuditQuery(filters: AuditFilters) {
  return useInfiniteQuery({
    // 只把筛选标签/上限放进 key；`since_ms` 的绝对时间在 queryFn 里算。
    queryKey: [
      ...auditQueryKey,
      filters.limit,
      filters.action.trim(),
      filters.result,
      filters.since,
    ],
    queryFn: ({ pageParam }) =>
      apiFetch<AuditListResponse>(buildAuditPath(filters, pageParam)),
    initialPageParam: null as AuditCursor | null,
    getNextPageParam: (last) =>
      last.has_more && last.next_cursor ? last.next_cursor : undefined,
    retry: false,
  })
}
