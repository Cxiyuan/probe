import { defineConfig, devices } from "@playwright/test"

// 只跑 chromium：本机管理后台是内网单用户场景，跨浏览器收益低。
// webServer 用 MSW（VITE_MOCK=1）起 dev server，e2e 不依赖真实 BFF / probe。
export default defineConfig({
  testDir: "./e2e",
  // mock 的规则/日志状态在页面内，每个用例独立 context 互不影响；串行更好定位问题。
  fullyParallel: false,
  workers: 1,
  forbidOnly: Boolean(process.env.CI),
  retries: process.env.CI ? 1 : 0,
  timeout: 45_000,
  expect: { timeout: 10_000 },
  reporter: [["list"], ["html", { open: "never" }]],
  outputDir: "test-results",
  use: {
    baseURL: "http://127.0.0.1:4173",
    trace: "retain-on-failure",
    screenshot: "only-on-failure",
    viewport: { width: 1440, height: 900 },
  },
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"] } }],
  webServer: {
    command: "VITE_MOCK=1 npm run dev -- --port 4173 --strictPort",
    url: "http://127.0.0.1:4173",
    reuseExistingServer: !process.env.CI,
    timeout: 120_000,
  },
})
