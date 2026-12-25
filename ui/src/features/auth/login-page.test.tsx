import { screen } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { describe, expect, it } from "vitest"

import { LoginPage } from "@/features/auth/login-page"
import { mockFetch } from "@/test/fetch-mock"
import { anonymousSession } from "@/test/fixtures"
import { renderWithProviders } from "@/test/render"

describe("LoginPage", () => {
  it("渲染管理员登录表单，口令字段是必填的密码输入", async () => {
    mockFetch({ "/api/ui/v1/auth/session": { body: anonymousSession } })

    renderWithProviders(<LoginPage />, { route: "/login" })

    expect(
      await screen.findByRole("heading", { name: "管理员登录" })
    ).toBeInTheDocument()

    const password = screen.getByLabelText("口令")
    expect(password).toHaveAttribute("type", "password")
    expect(password).toHaveAttribute("required")
    expect(screen.getByRole("button", { name: "登录" })).toBeEnabled()
  })

  it("口令被拒绝时展示错误提示，而不是跳转", async () => {
    const fetchMock = mockFetch({
      "/api/ui/v1/auth/session": { body: anonymousSession },
      "/api/ui/v1/auth/login": {
        status: 401,
        body: {
          error: { code: "invalid_credentials", message: "口令不正确" },
        },
      },
    })

    renderWithProviders(<LoginPage />, { route: "/login" })
    await screen.findByRole("heading", { name: "管理员登录" })

    const user = userEvent.setup()
    await user.type(screen.getByLabelText("口令"), "bad-password")
    await user.click(screen.getByRole("button", { name: "登录" }))

    expect(await screen.findByText("口令不正确")).toBeInTheDocument()
    expect(fetchMock).toHaveBeenCalledWith(
      "/api/ui/v1/auth/login",
      expect.objectContaining({ method: "POST" })
    )
    expect(screen.getByLabelText("口令")).toHaveAttribute(
      "aria-invalid",
      "true"
    )
  })
})
