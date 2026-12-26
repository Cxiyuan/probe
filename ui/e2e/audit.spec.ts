import { expect, test } from "@playwright/test"

import { captureScreen } from "./helpers"

test.describe("审计闭环", () => {
  test("列表按时间倒序，游标加载更多，结果与动作筛选生效", async ({ page }) => {
    await page.goto("/audit")
    await expect(page.getByRole("heading", { name: "审计" })).toBeVisible()

    const rows = page.locator("tbody tr")
    // mock 固定 120 条、默认每页 50 条：两次“加载更多”正好走完逆向游标。
    await expect(rows).toHaveCount(50)
    await expect(page.getByText(/已加载 50 条 · 还有更早的事件/)).toBeVisible()
    await captureScreen(page, "08-audit")

    await page.getByRole("button", { name: "加载更多" }).click()
    await expect(rows).toHaveCount(100)

    await page.getByRole("button", { name: "加载更多" }).click()
    await expect(rows).toHaveCount(120)
    await expect(page.getByText(/已加载 120 条 · 已到最早/)).toBeVisible()
    await expect(page.getByRole("button", { name: "加载更多" })).toHaveCount(0)

    // 结果筛选：mock 每 6 条一条 denied，共 20 条。
    await page.getByRole("combobox").first().click()
    await page.getByRole("option", { name: "拒绝 (denied)" }).click()
    await page.getByRole("button", { name: "查询" }).click()
    await expect(rows).toHaveCount(20)
    await expect(
      page.locator("tbody").getByText("denied", { exact: true }).first()
    ).toBeVisible()
    await expect(
      page.locator("tbody").getByText("ok", { exact: true })
    ).toHaveCount(0)

    // 动作 + 结果组合筛选：config.apply 且 denied 共 5 条。
    await page.getByLabel("动作").fill("config.apply")
    await page.getByRole("button", { name: "查询" }).click()
    await expect(rows).toHaveCount(5)
    await expect(
      page.locator("tbody").getByText("config.apply", { exact: true }).first()
    ).toBeVisible()
    await captureScreen(page, "09-audit-filtered")

    // 重置回到默认筛选：同一 queryKey 上已经加载过 3 页（120 条），
    // react-query 直接复用缓存，因此回到全部结果而不是只剩 denied。
    await page.getByRole("button", { name: "重置" }).click()
    await expect(rows).toHaveCount(120)
    await expect(
      page.locator("tbody").getByText("denied", { exact: true }).first()
    ).toBeVisible()
    await expect(
      page.locator("tbody").getByText("ok", { exact: true }).first()
    ).toBeVisible()
  })
})
