import { defineConfig, devices } from "@playwright/test"

// 只跑 chromium：本机管理后台是内网单用户场景，跨浏览器收益低。
// webServer 用 MSW（VITE_MOCK=1）起 dev server，e2e 不依赖真实 BFF / probe。
const HOST = "127.0.0.1"
const PORT = 4173
const BASE_URL = `http://${HOST}:${PORT}`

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
    baseURL: BASE_URL,
    trace: "retain-on-failure",
    screenshot: "only-on-failure",
    viewport: { width: 1440, height: 900 },
  },
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"] } }],
  webServer: {
    // mock 开关必须走 env，不能写在 command 前缀里：`cmd VAR=1 ...` 只对 POSIX shell
    // 成立，且会被外部 VITE_MOCK 影响；env 由 Playwright 合并到子进程并覆盖同名变量。
    // 端口/严格模式一起钉死，避免 vite 悄悄换端口后 e2e 打到别的服务。
    command: `npm run dev -- --port ${PORT} --strictPort`,
    env: { VITE_MOCK: "1" },
    url: BASE_URL,
    // 不复用已有服务：本地 4173 上如果是旧版本或没开 mock 的 dev server，
    // 复用会让 e2e 静默跑在错误的服务上，假绿比失败更糟。端口被占就直接报错。
    reuseExistingServer: false,
    timeout: 120_000,
  },
})
