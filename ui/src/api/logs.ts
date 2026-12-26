import { useQuery } from "@tanstack/react-query"

import { apiFetch } from "./client"
import type { LogsResponse } from "./types"

export interface LogQuery {
  limit: number
  level: string
  since: string
  q: string
}

/**
 * SSE 失败后回退轮询的周期：与概览页的 5 s 不同，journald 是管理面只读查询，
 * 10 s 足够“还能看到新日志”，又不会把 BFF 线程池占满。
 */
export const LOGS_FALLBACK_POLL_MS = 10_000

export interface LogsQueryOptions {
  /** 实时尾随失败后回退轮询：`true` 时按 `LOGS_FALLBACK_POLL_MS` 自动刷新。 */
  polling?: boolean
}

export function useLogsQuery(query: LogQuery, options: LogsQueryOptions = {}) {
  return useQuery({
    queryKey: ["logs", query],
    queryFn: () => {
      const params = new URLSearchParams()
      params.set("limit", String(query.limit))
      if (query.level && query.level !== "all") {
        params.set("level", query.level)
      }
      if (query.since && query.since !== "all") {
        params.set("since", query.since)
      }
      if (query.q.trim()) {
        params.set("q", query.q.trim())
      }
      return apiFetch<LogsResponse>(`/logs?${params.toString()}`)
    },
    refetchInterval: options.polling === true ? LOGS_FALLBACK_POLL_MS : false,
    retry: false,
  })
}

/**
 * `GET /logs/stream` 的 SSE 路径。过滤口径必须与 `GET /logs` 完全一致（BFF 侧的
 * `parse_filters` 就是同一份）：`level` 是最低级别、`q` 是子串、`since` 是时间窗；
 * `lines` 与 `limit` 同义，是**过滤前**的回放上限。
 */
export function logsStreamPath(query: LogQuery): `/logs/stream?${string}` {
  const params = new URLSearchParams()
  params.set("lines", String(query.limit))
  if (query.level && query.level !== "all") {
    params.set("level", query.level)
  }
  if (query.since && query.since !== "all") {
    params.set("since", query.since)
  }
  if (query.q.trim()) {
    params.set("q", query.q.trim())
  }
  return `/logs/stream?${params.toString()}`
}
