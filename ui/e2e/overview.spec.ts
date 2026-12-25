import { expect, test } from "@playwright/test"

import { captureScreen } from "./helpers"

test.describe("概览闭环", () => {
  test("展示四张统计卡、趋势图容器与探针版本", async ({ page }) => {
    // mock 默认已登录（键不存在即已登录），直接访问受保护路由。
    await page.goto("/")
    await expect(page.getByRole("heading", { name: "概览" })).toBeVisible()

    for (const label of ["抓包", "命中规则", "送入引擎", "引擎发送"]) {
      await expect(page.getByText(label, { exact: true })).toBeVisible()
    }

    // 趋势图容器（ChartContainer 的 data-chart）与采样来源说明。
    await expect(page.locator("[data-chart]").first()).toBeVisible()
    await expect(page.getByText(/来源\s*落库采样/)).toBeVisible()

    // 探针版本卡片取自 mock 的 /api/v1/health。
    await expect(page.getByText("探针版本", { exact: true })).toBeVisible()
    await expect(page.getByText("v1.1.2-mock", { exact: true })).toBeVisible()
    await expect(page.getByText("contract-v1.4.0", { exact: true })).toBeVisible()

    await captureScreen(page, "02-overview")
  })

  test("?mock=offline 单独断言离线 Alert 与状态徽标", async ({ page }) => {
    await page.goto("/?mock=offline")
    await expect(page).toHaveURL(/\?mock=offline$/)
    await expect(page.getByText("探针 API 不可达")).toBeVisible()
    await expect(page.getByText(/probe_unreachable/)).toBeVisible()
    await expect(page.getByText("探针不可达", { exact: true })).toBeVisible()
    // 离线时结构保留：概览标题与统计卡仍渲染，只是数值降级为 “—”。
    await expect(page.getByRole("heading", { name: "概览" })).toBeVisible()
    await expect(page.getByText("抓包", { exact: true })).toBeVisible()
  })
})
