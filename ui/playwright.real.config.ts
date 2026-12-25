import { defineConfig, devices } from "@playwright/test"

// 真实 BFF 的 e2e：SPA 由 `python -m manger`（MANGER_UI_DIR=ui/dist）托管，
// 浏览器拿到的就是生产构建产物；没有 MSW、没有 fetch mock、没有 probe/helper。
//
// 刻意不配 webServer：BFF 需要 Python 依赖 + SPA 构建产物，由 CI 的
// ui-real-bff job 启动并等 /api/ui/v1/healthz 200；Playwright 只当客户端。
// baseURL 钉死回环地址，和 BFF 的 Host 守卫同一口径：换端口/主机名必须显式
// 改这里，不允许悄悄打到 mock 的 dev server 上（假绿比失败更糟）。
const BASE_URL = "http://127.0.0.1:8080"

export default defineConfig({
  testDir: "./e2e-real",
  // 真实 BFF 的会话与草稿是共享状态：串行执行，失败能定位到具体一步。
  fullyParallel: false,
  workers: 1,
  forbidOnly: Boolean(process.env.CI),
  retries: process.env.CI ? 1 : 0,
  // 登录要跑 scrypt、配置页要串几个真实请求，CI 上比 MSW 用例慢是预期的。
  timeout: 60_000,
  expect: { timeout: 15_000 },
  reporter: [
    ["list"],
    ["html", { open: "never", outputFolder: "playwright-report-real" }],
  ],
  // 失败现场（trace/截图）单独落盘，不与 MSW 用例的 test-results 混在一起。
  outputDir: "test-results-real",
  use: {
    baseURL: BASE_URL,
    trace: "retain-on-failure",
    screenshot: "only-on-failure",
    viewport: { width: 1440, height: 900 },
  },
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"] } }],
})
