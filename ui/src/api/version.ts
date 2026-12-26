import { useQuery } from "@tanstack/react-query"

import { apiFetch } from "./client"
import type { EngineCheckResponse, VersionResponse } from "./types"

/**
 * `GET /version`（T-41 的 BFF 侧）：BFF/probe/helper 三方版本。
 *
 * 端点对 probe 不可达、helper 不可用都回 **200**（各段自带 `available`/`reachable`
 * 与 `error`），所以这里的错误分支只覆盖 BFF 自身的 4xx/5xx/网络故障。页面不能把
 * “probe 掉线” 当成 “版本页加载失败”。
 */
export const versionQueryKey = ["version"] as const

export function useVersionQuery() {
  return useQuery({
    queryKey: versionQueryKey,
    queryFn: () => apiFetch<VersionResponse>("/version"),
    retry: 1,
  })
}

/**
 * `POST /engines/zeek/check`：同步触发 probe 的 `check_once()`，返回与 `GET /engines`
 * 同形状的引擎视图（BFF 仍是透传，`SchemaOr` 回落 UI 投影）。写操作，`apiFetch`
 * 自动带 `X-CSRF-Token`。
 */
export function checkZeekEngine(): Promise<EngineCheckResponse> {
  return apiFetch<EngineCheckResponse>("/engines/zeek/check", {
    method: "POST",
  })
}
