/**
 * 生成契约之上的派生助手（T-50）。
 *
 * 契约唯一来源是 BFF 的 `GET /api/ui/v1/openapi.json`；`schema.d.ts` 由
 * `npm run sync:openapi` 生成，`openapi-contract` job 做漂移检查。本文件只做一件事：
 * 从生成类型推导前端可用的形状，不重复描述任何字段。能用到的三层：
 *
 * - 路径：`ApiPath` / `ApiPathArg`（`paths` 的 key 去掉 `/api/ui/v1` 前缀，路径参数
 *   变成模板字符串），`apiFetch` 的 path 参数用它，端点改名/删除会直接编译失败；
 * - 请求体：`SchemaOf<"DraftBody">`（`components["schemas"]`）；
 * - 响应体：`OpOk<"overview_api_ui_v1_overview_get">`（`operations[...].responses`）。
 *
 * 现状（W20 之后）：除 probe 透传与改口令外，所有端点都声明了 `response_model`，
 * `types.ts` 直接派生 `OpOk<operation>`/`OpCreated<operation>`，UI 侧投影已删干净。
 * 仍是自由 dict 的只有 `GET /stats`、`GET /engines`、`POST /engines/zeek/check`、
 * `GET /config` 与 `POST /settings/password`，它们继续用
 * `SchemaOr<"<operation>", <UI 侧投影>>` 回落到手写投影。BFF 一旦补上模型，
 * `SchemaOr` 会自动改用生成类型，字段对不上会立刻让 typecheck 失败（而不是静默漂移）。
 * 补模型属于 `src/manger` 的范围，不在前端改。
 */
import type {
  components as Components,
  operations as Operations,
  paths as Paths,
} from "./schema"

// 生成契约里只有这三块：`components`（具名模型）、`operations`（端点）、`paths`（路由）。
export type { components, operations, paths } from "./schema"

/** `apiFetch` 运行时拼的前缀，也是 `paths` 里每个 key 的前缀。 */
export const API_PREFIX = "/api/ui/v1"

/**
 * “契约里没有可用模型”判据：`unknown`（连 dict 都没声明）或
 * `{[key: string]: unknown}`（声明了 dict 但没写字段）。目前 `GET /stats`、
 * `GET /engines`、`POST /engines/zeek/check`、`GET /config`、`POST /settings/password`
 * 五个端点的 2xx 命中这条判据。
 */
export type IsFreeForm<T> = unknown extends T
  ? true
  : string extends keyof T
    ? true
    : false

/** 某个操作的 JSON 响应体；`Status` 默认 `200`，创建类端点显式传 `201`。 */
export type JsonBody<T, Status extends number = 200> = T extends {
  responses: Record<Status, { content: { "application/json": infer R } }>
}
  ? R
  : never

/** 操作对象的 200 响应体。 */
export type JsonOk<T> = JsonBody<T>

/** 操作对象的 201 响应体（目前只有 `POST /rules`）。 */
export type JsonCreated<T> = JsonBody<T, 201>

/** 操作名 → 200 响应体。 */
export type OpOk<Op extends keyof Operations> = JsonBody<Operations[Op]>

/** 操作名 → 201 响应体。 */
export type OpCreated<Op extends keyof Operations> = JsonBody<
  Operations[Op],
  201
>

/**
 * 操作名 → JSON 请求体。没有请求体的端点是 `never`（生成类型里是
 * `requestBody?: never`），有请求体但没写 schema 的端点会退化成
 * `{[key: string]: unknown}`（例如 `POST /rules`）。
 */
export type OpRequest<Op extends keyof Operations> = Operations[Op] extends {
  requestBody?: infer B
}
  ? B extends { content: { "application/json": infer R } }
    ? R
    : never
  : never

/** `components["schemas"]`，即 spec 里的具名模型。 */
export type Schemas = Components["schemas"]

/** 具名模型，例如 `SchemaOf<"DraftBody">`。 */
export type SchemaOf<K extends keyof Schemas> = Schemas[K]

/** 422 校验错误（FastAPI 的 `HTTPValidationError`）。 */
export type ValidationErrorBody = Schemas["HTTPValidationError"]

/**
 * 响应体派生：端点已声明模型就用生成类型，否则回落到 `Fallback`（UI 侧投影）。
 *
 * 回落在过渡期是必须的 —— 生成类型是 `{[key: string]: unknown}` 时没有可用的字段
 * 信息；但字段一旦进契约，这里会自动切过去，让手写投影变成“未被使用的兜底”。
 */
export type SchemaOr<Op extends keyof Operations, Fallback> =
  IsFreeForm<OpOk<Op>> extends true ? Fallback : OpOk<Op>

/** `paths` 的 key 去掉公共前缀后的相对路径，例如 `/rules/{rule_id}`。 */
type UiPaths = {
  [K in keyof Paths]: K extends `${typeof API_PREFIX}${infer Rest}`
    ? Rest
    : never
}[keyof Paths]

/** 把 `{rule_id}` 这类路径参数换成模板字符串位置。 */
type FillParams<P extends string> =
  P extends `${infer Head}{${string}}${infer Tail}`
    ? `${Head}${string}${FillParams<Tail>}`
    : P

/**
 * `apiFetch` 接受的相对路径模板，例如 `/overview`、`/rules/${string}`、
 * `/config/revisions/${string}/rollback`。只允许契约里真实存在的端点。
 */
export type ApiPath = FillParams<UiPaths>

/** 相对路径 + 可选查询串，例如 `/logs?limit=200`。 */
export type ApiPathArg = ApiPath | `${ApiPath}?${string}`

/** MSW 的路由写法：`{rule_id}` → `:rule_id`（dev mock 与真实契约对齐）。 */
type MockPath<P extends string> =
  P extends `${infer Head}{${infer Param}}${infer Tail}`
    ? `${Head}:${Param}${MockPath<Tail>}`
    : P

/** dev mock（`src/dev/mock.ts`）能注册的路由，例如 `/rules/:rule_id`。 */
export type MockApiPath = MockPath<UiPaths>
