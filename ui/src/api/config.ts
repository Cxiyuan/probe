import { useQuery } from "@tanstack/react-query"

import { ApiError, apiFetch, errorMessage } from "./client"
import type {
  ConfigApplyInput,
  ConfigApplyResult,
  ConfigDraft,
  ConfigDraftInput,
  ConfigRevision,
  ConfigRevisionsResponse,
  ConfigRollbackInput,
  ConfigValidateInput,
  ConfigValidationResult,
  EffectiveConfigResponse,
  SystemRestartResponse,
} from "./types"
import { formatIso, formatTime } from "@/lib/format"

// 与 BFF 的草稿上限保持一致：48 KiB（字节数按 UTF-8 计算，不是字符数）。
export const MAX_DRAFT_BYTES = 48 * 1024

export const configQueryKey = ["config"] as const
export const effectiveConfigQueryKey = ["config", "effective"] as const
export const configDraftQueryKey = ["config", "draft"] as const
export const configRevisionsQueryKey = ["config", "revisions"] as const

export function useEffectiveConfigQuery() {
  return useQuery({
    queryKey: effectiveConfigQueryKey,
    queryFn: () => apiFetch<EffectiveConfigResponse>("/config"),
    retry: 1,
  })
}

/**
 * 最新草稿。`204`/`404 draft_not_found` 都是正常态（还没有草稿），
 * 统一归一成 null，避免页面把“无草稿”当成请求失败。
 */
export function useConfigDraftQuery() {
  return useQuery({
    queryKey: configDraftQueryKey,
    queryFn: async (): Promise<ConfigDraft | null> => {
      try {
        return await apiFetch<ConfigDraft>("/config/draft")
      } catch (error) {
        if (error instanceof ApiError && error.code === "draft_not_found") {
          return null
        }
        throw error
      }
    },
    retry: false,
  })
}

export function useConfigRevisionsQuery() {
  return useQuery({
    queryKey: configRevisionsQueryKey,
    queryFn: () => apiFetch<ConfigRevisionsResponse>("/config/revisions"),
    retry: 1,
  })
}

export function saveConfigDraft(content: string): Promise<ConfigDraft> {
  const body: ConfigDraftInput = { content }
  return apiFetch<ConfigDraft>("/config/draft", {
    method: "PUT",
    body,
  })
}

export function validateConfig(
  body: ConfigValidateInput
): Promise<ConfigValidationResult> {
  return apiFetch<ConfigValidationResult>("/config/validate", {
    method: "POST",
    body,
  })
}

export function applyConfig(
  body: ConfigApplyInput
): Promise<ConfigApplyResult> {
  return apiFetch<ConfigApplyResult>("/config/apply", {
    method: "POST",
    body,
  })
}

export function rollbackConfig(
  revision: string,
  restart: boolean
): Promise<ConfigApplyResult> {
  const body: ConfigRollbackInput = { restart }
  return apiFetch<ConfigApplyResult>(
    `/config/revisions/${encodeURIComponent(revision)}/rollback`,
    { method: "POST", body }
  )
}

export function restartProbe(): Promise<SystemRestartResponse> {
  // 契约里 /system/restart 没有请求体；BFF 仍接受空 JSON 对象，保持既有运行时行为。
  return apiFetch<SystemRestartResponse>("/system/restart", {
    method: "POST",
    body: {},
  })
}

/** UTF-8 字节数；BFF 按规范化后的文本计 size，编辑期间先按原文本提示上限。 */
export function draftByteSize(content: string): number {
  return new TextEncoder().encode(content).length
}

export function shortRevision(revision: string | null | undefined): string {
  return revision ? revision.slice(0, 12) : "—"
}

/** 历史版本时间兼容 ISO 字符串与 epoch 秒/毫秒。 */
export function revisionTime(
  value: string | number | null | undefined
): string {
  if (value === undefined || value === null) {
    return "—"
  }
  if (typeof value === "string") {
    return formatIso(value)
  }
  return formatTime(value < 1_000_000_000_000 ? value * 1000 : value)
}

function detailRecord(error: ApiError): Record<string, unknown> | null {
  if (!error.detail || typeof error.detail !== "object") {
    return null
  }
  return error.detail as Record<string, unknown>
}

/** 契约里校验失败把 probe 的 stderr 尾巴放在 error.detail.stderr_tail。 */
export function configStderrTail(error: unknown): string | null {
  if (!(error instanceof ApiError)) {
    return null
  }
  const value = detailRecord(error)?.stderr_tail
  return typeof value === "string" && value.trim() ? value : null
}

/** 校验/应用失败时优先展示 stderr_tail，没有才退回 error.message。 */
export function configFailureDetail(error: unknown): string {
  return configStderrTail(error) ?? errorMessage(error)
}

/**
 * 配置已落盘但 restart 失败：BFF 在错误封套里带 detail.applied=true。
 * 这不是“完全失败”，页面应显示警告而不是 destructive 失败。
 */
export function appliedButRestartFailed(error: unknown): boolean {
  if (!(error instanceof ApiError)) {
    return false
  }
  return detailRecord(error)?.applied === true
}

export function isHelperUnavailable(error: unknown): boolean {
  return (
    error instanceof ApiError &&
    (error.code === "helper_unavailable" || error.status === 503)
  )
}

export function isHelperUnsupported(error: unknown): boolean {
  return (
    error instanceof ApiError &&
    (error.code === "helper_unsupported" || error.status === 501)
  )
}

export function isRevisionConflict(error: unknown): boolean {
  return (
    error instanceof ApiError &&
    (error.code === "revision_conflict" || error.status === 409)
  )
}

export function sortRevisions(
  revisions: ConfigRevision[] | undefined
): ConfigRevision[] {
  if (!revisions) {
    return []
  }
  const milliseconds = (value: string | number): number => {
    if (typeof value === "number") {
      return value < 1_000_000_000_000 ? value * 1000 : value
    }
    const parsed = Date.parse(value)
    return Number.isNaN(parsed) ? 0 : parsed
  }
  return [...revisions].sort(
    (left, right) =>
      milliseconds(right.created_at) - milliseconds(left.created_at)
  )
}
