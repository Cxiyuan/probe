import { screen } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { describe, expect, it } from "vitest"

import { SettingsPage } from "@/features/settings/settings-page"
import { mockFetch } from "@/test/fetch-mock"
import { settingsFixture } from "@/test/fixtures"
import { renderWithProviders } from "@/test/render"

describe("SettingsPage", () => {
  it("能力矩阵区分已开放与未开放，并给出未开放项的依赖", async () => {
    mockFetch({ "/api/ui/v1/settings": { body: settingsFixture } })

    renderWithProviders(<SettingsPage />, { route: "/settings" })

    expect(
      await screen.findByText("能力矩阵", { exact: true })
    ).toBeInTheDocument()

    expect(screen.getByText("已开放")).toBeInTheDocument()
    expect(screen.getByText("未开放")).toBeInTheDocument()
    expect(screen.getByText("修改管理口令", { selector: "span" })).toBeInTheDocument()
    expect(screen.getByText("编辑探针配置", { selector: "span" })).toBeInTheDocument()
    expect(
      screen.getByText(/依赖：probe --check-config \+ root helper/)
    ).toBeInTheDocument()
    // 只读参数仍在：口令最短长度取服务端返回。
    expect(screen.getByText("12 位")).toBeInTheDocument()
  })

  it("改口令两次输入不一致时展示错误且禁用提交", async () => {
    const fetchMock = mockFetch({
      "/api/ui/v1/settings": { body: settingsFixture },
    })

    renderWithProviders(<SettingsPage />, { route: "/settings" })
    await screen.findByText("能力矩阵", { exact: true })

    const user = userEvent.setup()
    await user.type(screen.getByLabelText("当前口令"), "old-password-2026")
    await user.type(screen.getByLabelText("新口令"), "new-password-2026")
    await user.type(screen.getByLabelText("确认新口令"), "new-password-2027")

    expect(await screen.findByText("两次输入不一致")).toBeInTheDocument()
    expect(screen.getByRole("button", { name: "更新口令" })).toBeDisabled()
    // 不一致时不发 POST（mockFetch 未声明该路由，一发就会抛错）。
    expect(
      fetchMock.mock.calls.filter(([input]) =>
        String(input).includes("/settings/password")
      )
    ).toHaveLength(0)
  })
})
