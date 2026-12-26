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
  /**
   * 已知会返回空正文（204 / 空 200）的端点必须显式声明；未声明时空正文按
   * `invalid_response` 处理，避免把 BFF/网关的故障静默当成 `null`。
   */
  emptyBody?: boolean
}

/** `application/json` 与 `application/xxx+json`（BFF 会带 `; charset=utf-8`）。 */
const JSON_CONTENT_TYPE = /^application\/(?:[\w.-]+\+)?json\b/i

function isJsonContentType(value: string | null): boolean {
  return value !== null && JSON_CONTENT_TYPE.test(value.trim())
}

function invalidResponse(message: string): ApiError {
  return new ApiError(502, "invalid_response", message)
}

/** 错误封套的宽松解析：网关可能回 HTML/空正文，此时退化成 `http_error`。 */
function parseErrorPayload(text: string): unknown {
  if (!text.trim()) {
    return null
  }
  try {
    return JSON.parse(text) as unknown
  } catch {
    return null
  }
}

/**
 * 2xx 的正文必须是非空 JSON：空正文只有端点显式声明 `emptyBody` 才允许回 null，
 * `Content-Type` 不是 JSON 或解析失败一律抛 `ApiError(502, "invalid_response")`。
 * 之前这里把两种失败都解析成 null，页面会把“BFF 挂了/回错东西”当成“没有数据”。
 */
function parseSuccessPayload(
  path: string,
  response: Response,
  text: string,
  emptyBody: boolean
): unknown {
  if (!text.trim()) {
    if (emptyBody) {
      return null
    }
    throw invalidResponse(
      `BFF 返回了空正文（${path} · HTTP ${response.status}），期望 JSON`
    )
  }
  const contentType = response.headers.get("Content-Type")
  if (!isJsonContentType(contentType)) {
    throw invalidResponse(
      `BFF 返回了非 JSON 响应（${path} · Content-Type: ${
        contentType ?? "缺失"
      }）`
    )
  }
  try {
    return JSON.parse(text) as unknown
  } catch {
    throw invalidResponse(`BFF 返回的 JSON 无法解析（${path}）`)
  }
}

/**
 * 唯一出口：路径必须来自生成契约（`ApiPath`），端点改名/删除会在这里编译失败。
 * Cookie、CSRF、错误封套的运行时行为保持不变；2xx 额外校验 Content-Type 与 JSON 正文
 * （见 `parseSuccessPayload`）。
 */
export async function apiFetch<T>(
  path: ApiPathArg,
  options: ApiOptions = {}
): Promise<T> {
  const { method = "GET", body, signal, emptyBody = false } = options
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

  const text = await response.text()

  if (!response.ok) {
    const envelope = parseErrorPayload(
      text
    ) as Partial<ApiErrorEnvelope> | null
    const error = envelope?.error
    throw new ApiError(
      response.status,
      error?.code ?? "http_error",
      error?.message ?? `HTTP ${response.status}`,
      error?.detail
    )
  }

  return parseSuccessPayload(path, response, text, emptyBody) as T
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
