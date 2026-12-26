import { screen, waitFor } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { describe, expect, it } from "vitest"

import { AuditPage } from "@/features/audit/audit-page"
import { mockFetch } from "@/test/fetch-mock"
import { auditEventsFixture } from "@/test/fixtures"
import { renderWithProviders } from "@/test/render"

function pageQuery(call: unknown): URLSearchParams {
  return new URLSearchParams(String(call).split("?")[1] ?? "")
}

describe("AuditPage", () => {
  it("渲染审计列，并按 (ts_ms, id) 游标追加更早的一页", async () => {
    const events = auditEventsFixture()
    const fetchMock = mockFetch({
      "/api/ui/v1/audit": (path) => {
        const params = new URLSearchParams(path.split("?")[1] ?? "")
        if (params.get("before_ts_ms") === null) {
          return {
            body: {
              count: 2,
              events: events.slice(0, 2),
              has_more: true,
              next_cursor: { ts_ms: events[1].ts_ms, id: events[1].id },
            },
          }
        }
        return {
          body: {
            count: 1,
            events: events.slice(2),
            has_more: false,
            next_cursor: null,
          },
        }
      },
    })

    renderWithProviders(<AuditPage />, { route: "/audit" })

    // 列：ts/actor/method/path/status/result/action/client_ip 都要出现。
    expect(await screen.findByText("config.apply")).toBeInTheDocument()
    expect(screen.getByText("/api/ui/v1/config/apply")).toBeInTheDocument()
    // 两行事件的客户端 IP 相同：用 getAllByText 断言列已渲染。
    expect(screen.getAllByText("127.0.0.1")).toHaveLength(2)
    expect(screen.getAllByRole("row")).toHaveLength(3)

    const user = userEvent.setup()
    await user.click(screen.getByRole("button", { name: "加载更多" }))

    expect(await screen.findByText("auth.login")).toBeInTheDocument()
    expect(screen.getAllByRole("row")).toHaveLength(4)
    expect(screen.getByText(/已加载 3 条 · 已到最早/)).toBeInTheDocument()
    expect(
      screen.queryByRole("button", { name: "加载更多" })
    ).not.toBeInTheDocument()

    // 第二页请求必须把上页的 next_cursor 原样带回（两项成对）。
    const second = pageQuery(fetchMock.mock.calls.at(-1)?.[0])
    expect(second.get("before_ts_ms")).toBe(String(events[1].ts_ms))
    expect(second.get("before_id")).toBe(String(events[1].id))
  })

  it("动作筛选重新发请求，默认只查最近 24 小时", async () => {
    const events = auditEventsFixture()
    const fetchMock = mockFetch({
      "/api/ui/v1/audit": (path) => {
        const params = new URLSearchParams(path.split("?")[1] ?? "")
        const action = params.get("action")
        const matched = action
          ? events.filter((event) => event.action === action)
          : events
        return {
          body: {
            count: matched.length,
            events: matched,
            has_more: false,
            next_cursor: null,
          },
        }
      },
    })

    renderWithProviders(<AuditPage />, { route: "/audit" })
    await screen.findByText("config.apply")

    const first = pageQuery(fetchMock.mock.calls[0]?.[0])
    expect(first.get("limit")).toBe("50")
    expect(first.get("since_ms")).not.toBeNull()

    const user = userEvent.setup()
    await user.type(screen.getByLabelText("动作"), "auth.login")
    await user.click(screen.getByRole("button", { name: "查询" }))

    expect(await screen.findByText("auth.login")).toBeInTheDocument()
    expect(screen.queryByText("config.apply")).not.toBeInTheDocument()
    const last = pageQuery(fetchMock.mock.calls.at(-1)?.[0])
    expect(last.get("action")).toBe("auth.login")
  })

  it("加载失败给重试入口，没有事件时是独立空态", async () => {
    const failing = mockFetch({
      "/api/ui/v1/audit": {
        status: 500,
        body: {
          error: { code: "internal_error", message: "审计库不可用" },
        },
      },
    })

    renderWithProviders(<AuditPage />, { route: "/audit" })

    expect(await screen.findByText("审计加载失败")).toBeInTheDocument()
    expect(screen.getByText(/审计库不可用/)).toBeInTheDocument()
    expect(screen.getByRole("button", { name: "重试" })).toBeInTheDocument()
    expect(failing).toHaveBeenCalled()
    expect(screen.queryByText("没有匹配的审计事件")).not.toBeInTheDocument()

    mockFetch({
      "/api/ui/v1/audit": {
        body: { count: 0, events: [], has_more: false, next_cursor: null },
      },
    })

    renderWithProviders(<AuditPage />, { route: "/audit" })

    await waitFor(() =>
      expect(screen.getByText("没有匹配的审计事件")).toBeInTheDocument()
    )
  })
})
