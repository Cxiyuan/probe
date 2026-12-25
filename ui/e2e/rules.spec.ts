import { expect, test } from "@playwright/test"

import { captureScreen } from "./helpers"

test.describe("规则闭环", () => {
  test("列表 3 条，新建后出现，删除后消失", async ({ page }) => {
    await page.goto("/rules")
    await expect(page.getByRole("heading", { name: "规则" })).toBeVisible()

    const rows = page.locator("tbody tr")
    await expect(rows).toHaveCount(3)
    await expect(page.getByText(/共 3 条/)).toBeVisible()
    await expect(page.getByText("198.51.100.10", { exact: true })).toBeVisible()
    await captureScreen(page, "03-rules")

    // 新建：Dialog 表单 -> 列表多一条。
    await page.getByRole("button", { name: "新建规则" }).click()
    const dialog = page.getByRole("dialog")
    await expect(dialog.getByText("新建规则", { exact: true })).toBeVisible()
    await dialog.getByLabel("目的 IP").fill("203.0.113.9")
    await dialog.getByLabel("目的端口").fill("8080")
    await dialog.getByRole("button", { name: "创建规则" }).click()

    await expect(page.getByRole("dialog")).toBeHidden()
    await expect(rows).toHaveCount(4)
    await expect(page.getByText(/共 4 条/)).toBeVisible()
    await expect(page.getByText("203.0.113.9", { exact: true })).toBeVisible()

    // 删除：AlertDialog 确认 -> 行消失。
    await page.getByRole("button", { name: "删除规则 4" }).click()
    await expect(page.getByText("删除规则 #4？")).toBeVisible()
    await page.getByRole("button", { name: "删除", exact: true }).click()

    await expect(page.getByText("203.0.113.9", { exact: true })).toHaveCount(0)
    await expect(rows).toHaveCount(3)
    await expect(page.getByText(/共 3 条/)).toBeVisible()
  })
})
