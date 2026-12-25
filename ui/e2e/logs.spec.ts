import { expect, test } from "@playwright/test"

import { captureScreen } from "./helpers"

test.describe("日志闭环", () => {
  test("切换级别与关键字后条目数变化并渲染级别徽标", async ({ page }) => {
    await page.goto("/logs")
    await expect(page.getByRole("heading", { name: "日志" })).toBeVisible()

    const rows = page.locator("tbody tr")
    await expect(rows).toHaveCount(12)
    await expect(page.getByText(/12 条 · 来源 journald/)).toBeVisible()
    await captureScreen(page, "04-logs")

    // 级别 = warning：mock 按级别排名过滤，保留 warning 及以上（含 1 条 err）→ 4 条。
    const levelSelect = page.locator("form").first().getByRole("combobox").first()
    await levelSelect.click()
    await page.getByRole("option", { name: "warning", exact: true }).click()
    await page.getByRole("button", { name: "查询" }).click()

    await expect(page.getByText(/4 条 · 来源 journald/)).toBeVisible()
    await expect(rows).toHaveCount(4)
    // 级别徽标：被过滤掉的低级别不再出现。
    await expect(
      page.locator("tbody").getByText("err", { exact: true }).first()
    ).toBeVisible()
    await expect(page.locator("tbody").getByText("info", { exact: true })).toHaveCount(0)

    // 重置后回到 12 条，再用关键字 zeek 缩小到 1 条。
    await page.getByRole("button", { name: "重置" }).click()
    await expect(rows).toHaveCount(12)

    await page.getByLabel("关键字").fill("zeek")
    await page.getByRole("button", { name: "查询" }).click()
    await expect(page.getByText(/1 条 · 来源 journald/)).toBeVisible()
    await expect(rows).toHaveCount(1)
    await expect(page.getByText(/engine zeek available/)).toBeVisible()
    await expect(page.getByText(/过滤\s*“zeek”/)).toBeVisible()
  })
})
