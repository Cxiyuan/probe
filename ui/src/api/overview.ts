import { useQuery } from "@tanstack/react-query"

import { apiFetch } from "./client"
import type { HistoryResponse, OverviewResponse } from "./types"

export function useOverviewQuery() {
  return useQuery({
    queryKey: ["overview"],
    queryFn: () => apiFetch<OverviewResponse>("/overview"),
    refetchInterval: 5_000,
    retry: 1,
  })
}

export function useHistoryQuery(window = "15m") {
  return useQuery({
    queryKey: ["history", window],
    queryFn: () =>
      apiFetch<HistoryResponse>(
        `/stats/history?window=${encodeURIComponent(window)}`
      ),
    refetchInterval: 30_000,
    retry: 1,
  })
}
