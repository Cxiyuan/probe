import { API_PREFIX } from "./contract"
import type { ApiPathArg } from "./contract"
import type { ApiErrorEnvelope } from "./types"

export class ApiError extends Error {
  readonly status: number
  readonly code: string
  readonly detail?: unknown

  constructor(status: number, code: string, message: string, detail?: unknown) {
    super(message)
    this.name = "ApiError"
    this.status = status
    this.code = code
    this.detail = detail
  }
}

let csrfToken: string | null = null

export function setCsrfToken(token: string | null): void {
  csrfToken = token
}

export function getCsrfToken(): string | null {
  return csrfToken
}

type ApiMethod = "GET" | "POST" | "PUT" | "DELETE"

interface ApiOptions {
  method?: ApiMethod
  body?: unknown
  signal?: AbortSignal
}

function parseJson(text: string): unknown {
  if (!text) {
    return null
  }
  try {
    return JSON.parse(text) as unknown
  } catch {
    return null
  }
}

/**
 * 唯一出口：路径必须来自生成契约（`ApiPath`），端点改名/删除会在这里编译失败。
 * 运行时行为（Cookie、CSRF、错误封套）保持不变。
 */
export async function apiFetch<T>(
  path: ApiPathArg,
  options: ApiOptions = {}
): Promise<T> {
  const { method = "GET", body, signal } = options
  const headers: Record<string, string> = { Accept: "application/json" }

  if (body !== undefined) {
    headers["Content-Type"] = "application/json"
  }
  if (method !== "GET" && csrfToken) {
    headers["X-CSRF-Token"] = csrfToken
  }

  const response = await fetch(`${API_PREFIX}${path}`, {
    method,
    headers,
    credentials: "include",
    body: body === undefined ? undefined : JSON.stringify(body),
    signal,
  })

  const payload = parseJson(await response.text())

  if (!response.ok) {
    const envelope = payload as Partial<ApiErrorEnvelope> | null
    const error = envelope?.error
    throw new ApiError(
      response.status,
      error?.code ?? "http_error",
      error?.message ?? `HTTP ${response.status}`,
      error?.detail
    )
  }

  return payload as T
}

export function isUnauthenticated(error: unknown): boolean {
  return error instanceof ApiError && error.status === 401
}

export function errorMessage(error: unknown): string {
  if (error instanceof ApiError) {
    return error.message
  }
  if (error instanceof Error) {
    return error.message
  }
  return "未知错误"
}
