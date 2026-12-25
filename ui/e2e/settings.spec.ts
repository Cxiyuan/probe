import { expect, test } from "@playwright/test"

import { captureScreen } from "./helpers"

test.describe("设置闭环", () => {
  test("能力矩阵区分已开放/未开放，改口令两次不一致时报错且不提交", async ({
    page,
  }) => {
    const passwordPosts: string[] = []
    page.on("request", (request) => {
      if (
        request.method() === "POST" &&
        request.url().includes("/settings/password")
      ) {
        passwordPosts.push(request.url())
      }
    })

    await page.goto("/settings")
    await expect(page.getByRole("heading", { name: "设置" })).toBeVisible()
    await expect(page.getByText("能力矩阵", { exact: true })).toBeVisible()

    // 不硬编码能力条数：两类状态都出现，且未开放项给出依赖即可。
    await expect(
      page.getByText("已开放", { exact: true }).first()
    ).toBeVisible()
    await expect(
      page.getByText("未开放", { exact: true }).first()
    ).toBeVisible()
    await expect(page.getByText("编辑探针配置", { exact: true })).toBeVisible()
    await expect(page.getByText(/依赖：/).first()).toBeVisible()
    await captureScreen(page, "05-settings")

    // 两次新口令不一致：显示错误、按钮禁用、不发请求。
    await page
      .getByLabel("当前口令", { exact: true })
      .fill("probe-admin-old-2026")
    await page
      .getByLabel("新口令", { exact: true })
      .fill("probe-admin-new-2026")
    await page
      .getByLabel("确认新口令", { exact: true })
      .fill("probe-admin-new-2027")

    await expect(page.getByText("两次输入不一致")).toBeVisible()
    await expect(page.getByRole("button", { name: "更新口令" })).toBeDisabled()
    expect(passwordPosts).toEqual([])
  })
})
