import js from "@eslint/js"
import globals from "globals"
import reactHooks from "eslint-plugin-react-hooks"
import reactRefresh from "eslint-plugin-react-refresh"
import tseslint from "typescript-eslint"
import { defineConfig, globalIgnores } from "eslint/config"

export default defineConfig([
  globalIgnores([
    "dist",
    "public",
    // openapi-typescript 生成的契约类型，不参与手写风格约束。
    "src/api/schema.d.ts",
    "test-results",
    "playwright-report",
    "blob-report",
    // 真实 BFF 的 e2e 产物。
    "test-results-real",
    "playwright-report-real",
  ]),
  {
    files: ["**/*.{ts,tsx}"],
    extends: [
      js.configs.recommended,
      tseslint.configs.recommended,
      reactHooks.configs.flat.recommended,
      reactRefresh.configs.vite,
    ],
    languageOptions: {
      globals: globals.browser,
    },
    rules: {
      "react-refresh/only-export-components": "off",
    },
  },
  {
    // Playwright 用例与配置跑在 Node 里（process.env、test-results 路径）。
    files: [
      "e2e/**/*.ts",
      "e2e-real/**/*.ts",
      "playwright.config.ts",
      "playwright.real.config.ts",
    ],
    languageOptions: {
      globals: { ...globals.browser, ...globals.node },
    },
  },
])
