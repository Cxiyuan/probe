import { expect, test } from "@playwright/test"

import { captureScreen } from "./helpers"

// 与 src/dev/mock.ts 的 `PROBE_DOWN_KEY` 一致：置 1 后 `?mock=offline-after-good`
// 从下一次请求起回不可达，用来断言“离线保留上次成功数据”。
const PROBE_DOWN_KEY = "probe-ui-mock-probe-down"

test.describe("概览闭环", () => {
  test("展示统计卡、趋势图、contract-v1.5.0 业务态与模块健康卡", async ({
    page,
  }) => {
    // mock 默认已登录（键不存在即已登录），直接访问受保护路由。
    await page.goto("/")
    await expect(page.getByRole("heading", { name: "概览" })).toBeVisible()

    // 统计卡用 data-stat 标记定位：模块卡里也有“抓包”这类同名文案。
    for (const label of ["抓包", "命中规则", "送入引擎", "引擎发送"]) {
      await expect(page.locator(`[data-stat="${label}"]`)).toBeVisible()
    }

    // 趋势图容器（ChartContainer 的 data-chart）与采样来源说明。
    await expect(page.locator("[data-chart]").first()).toBeVisible()
    await expect(page.getByText(/来源\s*落库采样/)).toBeVisible()

    // 探针版本卡片取自 mock 的 /api/v1/health（v1.5.0）。
    await expect(page.getByText("探针版本", { exact: true })).toBeVisible()
    await expect(page.getByText("v1.1.2-mock", { exact: true })).toBeVisible()
    await expect(
      page.getByText("contract-v1.5.0", { exact: true })
    ).toBeVisible()

    // 业务态来自顶层 business（不是 engines/legacy state）。
    await expect(page.getByText("业务 运行中", { exact: true })).toBeVisible()
    await expect(page.getByText("探针可达", { exact: true })).toBeVisible()

    // 模块健康：七张卡都在，kafka 明确标注“期望态，非 broker 探活”。
    await expect(page.getByRole("heading", { name: "模块健康" })).toBeVisible()
    for (const id of [
      "capture",
      "flow",
      "spool",
      "zeek",
      "connector",
      "kafka",
      "suricata",
    ]) {
      await expect(page.locator(`[data-module="${id}"]`)).toBeVisible()
    }
    await expect(page.getByText(/期望态，非 broker 探活/)).toBeVisible()
    await expect(
      page.getByText("connector_control_state", { exact: true })
    ).toBeVisible()
    await expect(
      page.locator('[data-module="capture"]').getByText("eth1", { exact: true })
    ).toBeVisible()

    await captureScreen(page, "02-overview")
  })

  test("?mock=business-stopped：Kafka C 时业务已停止并给出原因", async ({
    page,
  }) => {
    await page.goto("/?mock=business-stopped")
    await expect(page.getByText("业务 已停止", { exact: true })).toBeVisible()
    // P0 #1：Kafka C 不得显示“运行中”。
    await expect(page.getByText("业务 运行中", { exact: true })).toBeHidden()
    await expect(
      page.getByText("业务已停止（connector 报告 Kafka C）")
    ).toBeVisible()
    await expect(page.getByText(/原因：kafka_unavailable/)).toBeVisible()
    await expect(page.getByText(/状态自/)).toBeVisible()

    // capture/flow/spool/suricata 都停（页面用 runtime_state，不是 legacy state）。
    for (const id of ["capture", "flow", "spool", "suricata"]) {
      await expect(
        page.locator(`[data-module="${id}"]`).getByText("stopped", {
          exact: true,
        })
      ).toBeVisible()
    }

    // connector 报 C + reason；kafka 是期望态 unavailable，不是 broker 探活。
    const connector = page.locator('[data-module="connector"]')
    await expect(
      connector.getByText("C", { exact: true }).first()
    ).toBeVisible()
    await expect(connector.getByText(/kafka unavailable/)).toBeVisible()
    const kafka = page.locator('[data-module="kafka"]')
    await expect(kafka.getByText("unavailable", { exact: true })).toBeVisible()
    await expect(kafka.getByText("stopped", { exact: true })).toBeVisible()

    await captureScreen(page, "03-overview-kafka-c")
  })

  test("?mock=offline 单独断言离线 Alert 与状态徽标", async ({ page }) => {
    await page.goto("/?mock=offline")
    await expect(page).toHaveURL(/\?mock=offline$/)
    await expect(page.getByText("探针 API 不可达")).toBeVisible()
    await expect(page.getByText(/probe_unreachable/)).toBeVisible()
    await expect(page.getByText("探针不可达", { exact: true })).toBeVisible()
    // 离线时结构保留：概览标题与统计卡仍渲染，只是数值降级为 “—”。
    await expect(page.getByRole("heading", { name: "概览" })).toBeVisible()
    await expect(page.locator('[data-stat="抓包"]')).toBeVisible()
    // 从来没有成功数据：不伪造业务态，模块区走空态。
    await expect(page.getByText("暂无模块健康数据")).toBeVisible()
    await expect(page.getByText(/^业务 /)).toHaveCount(0)
    await captureScreen(page, "05-overview-offline-empty")
  })

  test("?mock=offline-after-good：离线后保留上次成功数据并标记过期", async ({
    page,
  }) => {
    await page.goto("/?mock=offline-after-good")
    await expect(page.getByText("业务 运行中", { exact: true })).toBeVisible()
    await expect(
      page.locator('[data-module="capture"]').getByText("eth1", { exact: true })
    ).toBeVisible()
    await expect(
      page.getByText("12,884,901", { exact: true }).first()
    ).toBeVisible()

    // 不刷新页面（会丢组件内的“上次成功”快照），只把 mock 切成不可达再点刷新。
    await page.evaluate(
      (key) => window.localStorage.setItem(key, "1"),
      PROBE_DOWN_KEY
    )
    await page.getByRole("button", { name: "刷新" }).click()

    await expect(page.getByText("探针离线，展示上次成功数据")).toBeVisible()
    await expect(page.getByText(/数据过期/)).toBeVisible()
    // “生成于”只出现在离线 Alert（采样器卡片是“页面生成于 …”）。
    await expect(page.getByText(/数据过期 · 生成于/)).toBeVisible()
    await expect(page.getByText("离线（快照）", { exact: true })).toBeVisible()
    // P0 #4：业务/模块/统计继续渲染离线前的那一份。
    await expect(page.getByText("业务 运行中", { exact: true })).toBeVisible()
    await expect(
      page.locator('[data-module="capture"]').getByText("eth1", { exact: true })
    ).toBeVisible()
    await expect(
      page.getByText("12,884,901", { exact: true }).first()
    ).toBeVisible()

    await captureScreen(page, "04-overview-offline-stale")
  })
})
