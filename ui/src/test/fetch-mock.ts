import { vi } from "vitest"

export interface MockRoute {
  status?: number
  body: unknown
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
      return new Response(JSON.stringify(result.body), {
        status: result.status ?? 200,
        headers: { "Content-Type": "application/json" },
      })
    }
  )

  vi.stubGlobal("fetch", fetchMock)
  return fetchMock
}
