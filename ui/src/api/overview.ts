import { useQuery, useQueryClient } from "@tanstack/react-query"

import { apiFetch } from "./client"
import type { HistoryResponse, OverviewResponse } from "./types"

export const overviewQueryKey = ["overview"] as const

/**
 * UI 侧视图（在契约 payload 之上加两个客户端字段）：
 *
 * - `retained`：本次 BFF 响应 `probe.available=false`，`data` 是上一次成功快照，
 *   页面据此继续渲染业务/模块/统计并打“离线 / 数据过期”标记（W26 离线保留）；
 * - `poll_since_ms`：下一次轮询要带的 `since_ms`。它跟着缓存里的 payload 走，页面
 *   在渲染期不额外读 ref/state。
 */
export interface OverviewQueryData extends OverviewResponse {
  retained?: boolean
  poll_since_ms?: number | null
}

/**
 * `GET /overview` 的增量轮询（contract-v1.5.0 / W26）。
 *
 * `since_ms` 用上次**成功且非缓存**响应的 `generated_at_ms`：BFF 在 since 之后没有
 * 新采样时直接回缓存（`cached=true`，`generated_at_ms` 不变），省掉一次 probe 往返。
 * 基准放在上一次查询结果里（`poll_since_ms`），**不进 queryKey**——否则每次响应都换
 * key、触发新一轮请求，变成自激循环；页面上的刷新按钮仍用
 * `invalidateQueries(["overview"])` 触发同一个 query。
 *
 * 两个关键约束：
 * - `cached=true` 时只认数据、不换基准：缓存响应回的是上一次的 `generated_at_ms`，
 *   拿它当 since 会让“没有新采样”的窗口永远停在缓存上。
 * - 探针离线（`probe.available=false`）时保留上一次成功快照（`retained=true`），
 *   让页面在 probe 掉线期间继续展示业务态/模块卡/计数，而不是瞬间清空。
 */
export function useOverviewQuery() {
  const client = useQueryClient()

  return useQuery({
    queryKey: overviewQueryKey,
    queryFn: async (): Promise<OverviewQueryData> => {
      const previous =
        client.getQueryData<OverviewQueryData>(overviewQueryKey) ?? null
      const since = previous?.poll_since_ms ?? null
      // 无 since 的首次请求与带 since 的轮询分开写：模板字符串直接作为 apiFetch 参数
      // 才能被上下文类型收窄成契约路径（赋给中间变量会退化成 string）。
      const data =
        since === null
          ? await apiFetch<OverviewResponse>("/overview")
          : await apiFetch<OverviewResponse>(`/overview?since_ms=${since}`)
      const pollSince = data.cached ? since : data.generated_at_ms

      if (!data.probe.available && previous?.probe.available) {
        // 离线保留：只更新“保留”标记与离线原因，业务/模块/统计沿用上次成功的快照。
        return {
          ...previous,
          retained: true,
          poll_since_ms: pollSince,
          probe: {
            ...previous.probe,
            error: data.probe.error ?? previous.probe.error,
          },
        }
      }
      return { ...data, retained: false, poll_since_ms: pollSince }
    },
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
