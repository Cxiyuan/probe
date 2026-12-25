import { useQuery } from "@tanstack/react-query"

import { apiFetch } from "./client"
import type { LogsResponse } from "./types"

export interface LogQuery {
  limit: number
  level: string
  since: string
  q: string
}

export function useLogsQuery(query: LogQuery) {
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
    retry: false,
  })
}
