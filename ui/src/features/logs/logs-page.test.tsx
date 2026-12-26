import { screen } from "@testing-library/react"
import { describe, expect, it } from "vitest"

import { LogsPage } from "@/features/logs/logs-page"
import { mockFetch } from "@/test/fetch-mock"
import { renderWithProviders } from "@/test/render"

/**
 * W27 P2 #8：`logs_unavailable` 必须走独占分支。
 * 以前错误码还是 `logs_unavailable` 时 entries 为空，页面会同时渲染
 * “journald 不可用”和“没有匹配的日志”，把环境故障说成“没有日志”。
 */
describe("LogsPage 错误态", () => {
  it("journald 不可用时只渲染不可用提示，不同时显示空态", async () => {
    mockFetch({
      "/api/ui/v1/logs": {
        status: 503,
        body: {
          error: {
            code: "logs_unavailable",
            message: "journald is not available",
          },
        },
      },
    })

    renderWithProviders(<LogsPage />, { route: "/logs" })

    expect(await screen.findByText("journald 不可用")).toBeInTheDocument()
    expect(screen.queryByText("没有匹配的日志")).not.toBeInTheDocument()
    // 也不该落到通用加载失败分支（那是给网络/5xx 用的）。
    expect(screen.queryByText("日志加载失败")).not.toBeInTheDocument()
  })

  it("其它错误按“日志加载失败 + 重试”渲染，不误报 journald 不可用", async () => {
    mockFetch({
      "/api/ui/v1/logs": {
        status: 500,
        body: {
          error: { code: "internal_error", message: "journald 读取超时" },
        },
      },
    })

    renderWithProviders(<LogsPage />, { route: "/logs" })

    expect(await screen.findByText("日志加载失败")).toBeInTheDocument()
    expect(screen.getByText(/journald 读取超时/)).toBeInTheDocument()
    expect(screen.getByRole("button", { name: "重试" })).toBeInTheDocument()
    expect(screen.queryByText("journald 不可用")).not.toBeInTheDocument()
    expect(screen.queryByText("没有匹配的日志")).not.toBeInTheDocument()
  })
})
