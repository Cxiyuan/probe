import { expect, test } from "@playwright/test"

import {
  INVALID_PASSWORD,
  VALID_PASSWORD,
  captureScreen,
  useAnonymousMockSession,
} from "./helpers"

test.describe("登录闭环", () => {
  test("匿名访问跳转登录，错误口令提示，正确口令进入概览，退出登录", async ({
    page,
  }) => {
    await useAnonymousMockSession(page)

    // 匿名访问受保护路由 -> 守卫送回 /login，并记住来源。
    await page.goto("/")
    await expect(page).toHaveURL(/\/login$/)
    await expect(
      page.getByRole("heading", { name: "管理员登录" })
    ).toBeVisible()
    await captureScreen(page, "01-login")

    // 错误口令：mock 对短于最小长度的口令返回 401，页面展示 FieldError。
    await page.getByLabel("口令", { exact: true }).fill(INVALID_PASSWORD)
    await page.getByRole("button", { name: "登录" }).click()
    await expect(page.getByText(/口令不正确/)).toBeVisible()
    await expect(page).toHaveURL(/\/login$/)

    // 正确口令：写回 mock 登录态，回跳来源路由。
    await page.getByLabel("口令", { exact: true }).fill(VALID_PASSWORD)
    await page.getByRole("button", { name: "登录" }).click()
    await expect(page).toHaveURL(/127\.0\.0\.1:4173\/$/)
    await expect(page.getByRole("heading", { name: "概览" })).toBeVisible()

    // 退出登录清掉 mock 会话，回到登录页。
    await page.getByRole("button", { name: "退出登录" }).click()
    await expect(page).toHaveURL(/\/login$/)
    await expect(
      page.getByRole("heading", { name: "管理员登录" })
    ).toBeVisible()
  })
})
