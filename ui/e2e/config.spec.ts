import { expect, test } from "@playwright/test"

import { captureScreen } from "./helpers"

test.describe("配置闭环", () => {
  test("编辑草稿 → 保存 → 校验成功 → 应用后历史出现 revision", async ({
    page,
  }) => {
    await page.goto("/config")
    await expect(page.getByRole("heading", { name: "配置" })).toBeVisible()

    // mock 的 /settings 把 edit/apply/restart 都标为可用；但有效配置模板里的
    // api.token 是脱敏占位符，保存会在下面被 UI 先拦住。
    await expect(page.getByLabel("配置草稿 JSON")).toBeEditable()

    const editor = page.getByLabel("配置草稿 JSON")
    await expect(editor).toBeVisible()
    const initial = await editor.inputValue()
    expect(initial).toContain('"capture"')
    // 没有草稿时编辑器预填 GET /config 的有效配置模板。
    await expect(page.getByText(/还没有草稿/)).toBeVisible()

    // W30：probe 把 api.token 脱敏成 <redacted>，原样保存会覆盖真 token（BFF 400）。
    await expect(
      page.getByText("api.token 是脱敏占位符 <redacted>")
    ).toBeVisible()
    await expect(page.getByRole("button", { name: "保存草稿" })).toBeDisabled()

    // 删掉该字段并改 snaplen：先拦解除，保存重新可用。
    const parsed = JSON.parse(initial) as {
      capture?: { snaplen?: number }
      api?: Record<string, unknown>
    }
    if (parsed.api) {
      delete parsed.api.token
    }
    parsed.capture = { ...(parsed.capture ?? {}), snaplen: 131072 }
    const edited = JSON.stringify(parsed, null, 2)
    expect(edited).not.toBe(initial)
    await editor.fill(edited)
    await expect(
      page.getByText("api.token 是脱敏占位符 <redacted>")
    ).toHaveCount(0)
    await expect(page.getByRole("button", { name: "保存草稿" })).toBeEnabled()
    await expect(page.getByText(/有未保存改动/)).toBeVisible()

    await page.getByRole("button", { name: "保存草稿" }).click()
    await expect(page.getByText("草稿已保存")).toBeVisible()
    await expect(page.getByText(/已保存为草稿/)).toBeVisible()
    await captureScreen(page, "06-config")

    await page.getByRole("button", { name: "校验" }).click()
    await expect(page.getByText("配置校验通过")).toBeVisible()
    await expect(page.getByText("通过", { exact: true })).toBeVisible()
    await expect(page.getByText(/exit 0 · rev/)).toBeVisible()

    // 保存草稿不写探针；应用之后历史版本才 +1。
    await expect(page.getByRole("button", { name: /^回滚到/ })).toHaveCount(1)
    await page.getByRole("button", { name: "应用" }).click()
    const dialog = page.getByRole("alertdialog")
    await expect(dialog.getByText("应用草稿？")).toBeVisible()
    await dialog.getByRole("button", { name: "应用配置" }).click()

    await expect(page.getByText("配置已应用")).toBeVisible()
    await expect(page.getByRole("button", { name: /^回滚到/ })).toHaveCount(2)
    await expect(page.getByText("active", { exact: true })).toHaveCount(1)
    await captureScreen(page, "07-config-applied")
  })
})
