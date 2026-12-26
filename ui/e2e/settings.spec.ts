import { expect, test } from "@playwright/test"

import { captureScreen } from "./helpers"

test.describe("设置闭环", () => {
  test("版本卡展示三方版本与升级开关，引擎自检成功后展示结果", async ({
    page,
  }) => {
    await page.goto("/settings")
    await expect(page.getByRole("heading", { name: "设置" })).toBeVisible()

    await expect(page.getByText("组件版本", { exact: true })).toBeVisible()
    await expect(page.getByText("1.2.0-mock")).toBeVisible()
    await expect(page.getByText("0.0.0-dev+mock · P0")).toBeVisible()
    await expect(page.getByText("v1.1.2-dev+mock").first()).toBeVisible()
    // helper 的升级动作未开启（T-41 未落地），connector 版本未暴露。
    await expect(page.getByText("upgrade_enabled=false")).toBeVisible()
    await expect(page.getByText("未暴露", { exact: true })).toBeVisible()
    // 版本卡在首屏下方：滚到中间再截图（页面滚动的是 AppShell 内层容器）。
    await page
      .getByText("组件版本", { exact: true })
      .evaluate((element) => element.scrollIntoView({ block: "center" }))
    await captureScreen(page, "05b-settings-version")

    await page
      .getByRole("button", { name: "检查 zeek 引擎" })
      .scrollIntoViewIfNeeded()
    await page.getByRole("button", { name: "检查 zeek 引擎" }).click()
    await expect(page.getByText("link up (mock check_once)")).toBeVisible()
    await expect(page.getByText("1,500")).toBeVisible()
    await expect(
      page.getByRole("button", { name: "检查 zeek 引擎" })
    ).toBeEnabled()
    await page.getByText("link up (mock check_once)").scrollIntoViewIfNeeded()
    await captureScreen(page, "05c-settings-engine-check")
  })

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
