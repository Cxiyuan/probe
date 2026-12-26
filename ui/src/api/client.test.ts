import { describe, expect, it } from "vitest"

import { ApiError, apiFetch } from "@/api/client"
import { mockFetch } from "@/test/fetch-mock"

/** 断言 promise 以 ApiError 拒绝，并把错误实例交给调用方继续检查。 */
async function captureError(promise: Promise<unknown>): Promise<ApiError> {
  try {
    await promise
  } catch (error) {
    if (error instanceof ApiError) {
      return error
    }
    throw error
  }
  throw new Error("期望 apiFetch 抛 ApiError，但请求成功了")
}

/**
 * W27 P1 #5：2xx 不再把「空正文 / 非 JSON」静默解析成 null。
 * 只有显式声明 `emptyBody` 的端点才允许 null，其余一律
 * `ApiError(502, "invalid_response")`，让页面的 pending/error/empty 分得开。
 */
describe("apiFetch 的 2xx 响应校验", () => {
  it("正常 JSON 响应原样返回", async () => {
    mockFetch({
      "/api/ui/v1/healthz": { body: { status: "ok", version: "test" } },
    })

    await expect(apiFetch("/healthz")).resolves.toEqual({
      status: "ok",
      version: "test",
    })
  })

  it("空正文的 2xx 抛 502 invalid_response，而不是回 null", async () => {
    mockFetch({ "/api/ui/v1/healthz": {} })

    const error = await captureError(apiFetch("/healthz"))
    expect(error.status).toBe(502)
    expect(error.code).toBe("invalid_response")
    expect(error.message).toContain("空正文")
  })

  it("Content-Type 不是 JSON 的 2xx 抛 502 invalid_response", async () => {
    mockFetch({
      "/api/ui/v1/healthz": {
        rawBody: "<html><body>bad gateway</body></html>",
        contentType: "text/html",
      },
    })

    const error = await captureError(apiFetch("/healthz"))
    expect(error.status).toBe(502)
    expect(error.code).toBe("invalid_response")
    expect(error.message).toContain("text/html")
  })

  it("Content-Type 缺失的 2xx 也算契约漂移", async () => {
    mockFetch({
      "/api/ui/v1/healthz": { rawBody: '{"status":"ok"}', contentType: null },
    })

    const error = await captureError(apiFetch("/healthz"))
    expect(error.status).toBe(502)
    expect(error.code).toBe("invalid_response")
    expect(error.message).toContain("缺失")
  })

  it("JSON Content-Type 但正文畸形时抛 502 invalid_response", async () => {
    mockFetch({
      "/api/ui/v1/healthz": { rawBody: '{"status":', contentType: "application/json" },
    })

    const error = await captureError(apiFetch("/healthz"))
    expect(error.status).toBe(502)
    expect(error.code).toBe("invalid_response")
  })

  it("只有显式声明 emptyBody 的端点才允许返回 null", async () => {
    mockFetch({ "/api/ui/v1/healthz": { status: 204 } })

    await expect(
      apiFetch("/healthz", { emptyBody: true })
    ).resolves.toBeNull()
  })

  it("非 JSON 的错误响应仍按 HTTP 状态抛 http_error（错误封套保持宽松）", async () => {
    mockFetch({
      "/api/ui/v1/healthz": {
        status: 502,
        rawBody: "upstream connect error",
        contentType: "text/plain",
      },
    })

    const error = await captureError(apiFetch("/healthz"))
    expect(error.status).toBe(502)
    expect(error.code).toBe("http_error")
    expect(error.message).toBe("HTTP 502")
  })

  it("JSON 错误封套仍按 error.code/detail 透出", async () => {
    mockFetch({
      "/api/ui/v1/healthz": {
        status: 409,
        body: {
          error: {
            code: "helper_error",
            message: "another apply is running",
            detail: { helper_code: "apply_busy" },
          },
        },
      },
    })

    const error = await captureError(apiFetch("/healthz"))
    expect(error.status).toBe(409)
    expect(error.code).toBe("helper_error")
    expect(error.detail).toEqual({ helper_code: "apply_busy" })
  })
})
