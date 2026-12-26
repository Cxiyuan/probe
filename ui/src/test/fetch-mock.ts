import { vi } from "vitest"

export interface MockRoute {
  status?: number
  body?: unknown
  /**
   * 原样返回的响应正文（测非 JSON / 畸形 JSON 时用）：给了就不再 JSON.stringify。
   * 不传 `body` 也不传 `rawBody` 时返回空正文，用来测 2xx 空响应。
   */
  rawBody?: string
  /** 覆盖响应头的 Content-Type；`null` 表示不带这个头。 */
  contentType?: string | null
}

type MockRouteValue =
  MockRoute | ((path: string, init?: RequestInit) => MockRoute)

/**
 * 只替换 fetch 的极简路由 mock：
 * 键是去掉 origin 后的路径（例如 `/api/ui/v1/auth/session`），未声明即 fail loud，
 * 这样组件测试不会悄悄打到真实网络（本机没有 BFF 时也不会受环境影响）。
 */
export function mockFetch(routes: Record<string, MockRouteValue>) {
  const fetchMock = vi.fn(
    async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
      const url =
        typeof input === "string"
          ? input
          : input instanceof URL
            ? input.toString()
            : input.url
      const path = url.replace(/^https?:\/\/[^/]+/, "")
      const key = path.split("?")[0]
      const route = routes[key]

      if (!route) {
        throw new Error(
          `unexpected fetch ${init?.method ?? "GET"} ${path}; add it to mockFetch()`
        )
      }

      const result = typeof route === "function" ? route(path, init) : route
      const headers = new Headers()
      // 默认与真实 BFF（FastAPI JSONResponse）一致；`null` 用来模拟网关丢了头。
      const contentType =
        result.contentType === undefined ? "application/json" : result.contentType
      if (contentType !== null) {
        headers.set("Content-Type", contentType)
      }

      const response = new Response(
        result.rawBody === undefined ? JSON.stringify(result.body) : result.rawBody,
        { status: result.status ?? 200, headers }
      )
      if (contentType === null) {
        // Response 构造器会给字符串正文补默认 Content-Type（text/plain;charset=UTF-8），
        // `null` 要真正删掉这个头，才能模拟网关丢了 Content-Type。
        response.headers.delete("Content-Type")
      }
      return response
    }
  )

  vi.stubGlobal("fetch", fetchMock)
  return fetchMock
}
