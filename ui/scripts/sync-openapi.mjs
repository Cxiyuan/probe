#!/usr/bin/env node
/**
 * 从运行中的 BFF 拉 OpenAPI 文档，生成 ui/src/api/schema.d.ts。
 *
 *   MANGER_BASE_URL=http://127.0.0.1:8080 npm run sync:openapi
 *
 * 产物提交进仓库（CI 用 `git diff --exit-code` 做契约漂移检查）。生成内容必须
 * 只依赖 spec 与 openapi-typescript 版本，不能写入时间戳等易变信息。
 */
import { mkdir, writeFile } from "node:fs/promises"
import { dirname, resolve } from "node:path"
import { fileURLToPath } from "node:url"

import openapiTS, { astToString } from "openapi-typescript"

const here = dirname(fileURLToPath(import.meta.url))
const uiRoot = resolve(here, "..")
const outFile = resolve(uiRoot, "src", "api", "schema.d.ts")
const baseUrl = (process.env.MANGER_BASE_URL ?? "http://127.0.0.1:8080").replace(
  /\/+$/,
  ""
)
const specUrl = `${baseUrl}/api/ui/v1/openapi.json`

const response = await fetch(specUrl, { headers: { Accept: "application/json" } })
if (!response.ok) {
  throw new Error(`GET ${specUrl} -> HTTP ${response.status}`)
}

const spec = await response.json()
if (spec === null || typeof spec !== "object" || !("paths" in spec)) {
  throw new Error(`${specUrl} did not return an OpenAPI document`)
}

const ast = await openapiTS(spec)
const banner = [
  "/**",
  " * 由 scripts/sync-openapi.mjs 生成，请勿手改。",
  " * 来源：BFF GET /api/ui/v1/openapi.json",
  " * 更新：npm run sync:openapi（CI openapi-contract job 会做漂移检查）",
  " */",
  "",
].join("\n")

await mkdir(dirname(outFile), { recursive: true })
await writeFile(outFile, banner + astToString(ast), "utf8")
console.log(`wrote ${outFile} from ${specUrl}`)
