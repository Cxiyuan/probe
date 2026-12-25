import type { Page } from "@playwright/test"

// 与 src/dev/mock.ts 里的 AUTH_STORAGE_KEY 保持一致。
export const MOCK_AUTH_KEY = "probe-ui-mock-auth"

// mock 只接受 >= 12 位的口令（真实 BFF 的最小长度），用于稳定复现失败态。
export const VALID_PASSWORD = "probe-admin-e2e-2026"
export const INVALID_PASSWORD = "bad-pass"

/**
 * 把 mock 会话切成匿名。
 *
 * mock 的默认值（键不存在）是“已登录”，保证 `VITE_MOCK=1 npm run dev` 的人工
 * 预览不受影响；e2e 在页面脚本执行前用 initScript 预置 `probe-ui-mock-auth=0`。
 * 只在键不存在时写入，避免登录后的导航/刷新把状态又改回匿名。
 */
export async function useAnonymousMockSession(page: Page): Promise<void> {
  await page.addInitScript((key: string) => {
    if (window.localStorage.getItem(key) === null) {
      window.localStorage.setItem(key, "0")
    }
  }, MOCK_AUTH_KEY)
}

/** 每个闭环页面各存一张全页截图，CI 里作为 test-results artifact 上传。 */
export async function captureScreen(page: Page, name: string): Promise<void> {
  await page.screenshot({
    path: `test-results/screens/${name}.png`,
    fullPage: true,
  })
}
