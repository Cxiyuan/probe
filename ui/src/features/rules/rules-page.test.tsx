import { screen } from "@testing-library/react"
import { describe, expect, it } from "vitest"

import { RulesPage } from "@/features/rules/rules-page"
import { mockFetch } from "@/test/fetch-mock"
import { renderWithProviders } from "@/test/render"

describe("RulesPage", () => {
  it("没有规则时展示空态，而不是渲染空表格", async () => {
    mockFetch({
      "/api/ui/v1/rules": { body: { rules: [], count: 0 } },
    })

    renderWithProviders(<RulesPage />, { route: "/rules" })

    expect(await screen.findByText("没有匹配的规则")).toBeInTheDocument()
    expect(screen.getByText(/共\s*0 条/)).toBeInTheDocument()
    expect(screen.queryByRole("table")).not.toBeInTheDocument()
  })

  it("有规则时按行渲染并标出协议与数量", async () => {
    mockFetch({
      "/api/ui/v1/rules": {
        body: {
          rules: [
            {
              id: 1,
              src_ip: "any",
              dst_ip: "198.51.100.10",
              dst_port: 443,
              proto: "tcp",
            },
          ],
          count: 1,
        },
      },
    })

    renderWithProviders(<RulesPage />, { route: "/rules" })

    expect(await screen.findByText("198.51.100.10")).toBeInTheDocument()
    expect(screen.getByText(/共\s*1 条/)).toBeInTheDocument()
    expect(screen.getAllByRole("row")).toHaveLength(2) // 表头 + 1 行
    expect(screen.getByRole("button", { name: "删除规则 1" })).toBeInTheDocument()
  })
})
