import { describe, expect, expectTypeOf, it } from "vitest"

import type {
  ApiPathArg,
  IsFreeForm,
  OpOk,
  OpRequest,
  SchemaOf,
  ValidationErrorBody,
} from "@/api/contract"
import type {
  BootstrapResponse,
  ConfigApplyResult,
  ConfigDraft,
  ConfigRevisionsResponse,
  ConfigRollbackResult,
  ConfigValidateInput,
  ConfigValidationResult,
  EffectiveConfigProjection,
  EffectiveConfigResponse,
  LoginInput,
  LoginResponse,
  LogoutResponse,
  OverviewResponse,
  SessionResponse,
} from "@/api/types"

// 编译期契约测试：`npm run typecheck`（CI typecheck）失败即说明生成契约和前端假设脱节。
// 运行时只跑几条占位断言 —— 真正的内容在类型层。

const overviewPath: ApiPathArg = "/overview"
const paramPath: ApiPathArg = "/rules/42"
const queryPath: ApiPathArg = "/logs?limit=200"

describe("契约派生（T-50）", () => {
  it("路径模板来自 paths，并拒绝契约里不存在的端点", () => {
    expect([overviewPath, paramPath, queryPath]).toEqual([
      "/overview",
      "/rules/42",
      "/logs?limit=200",
    ])

    // @ts-expect-error /nope 不在生成契约的 paths 里
    const unknownPath: ApiPathArg = "/nope"
    expect(unknownPath).toBe("/nope")
  })

  it("请求体直接来自 components[schemas]（字段缺失/多余会编译失败）", () => {
    expectTypeOf<LoginInput>().toEqualTypeOf<SchemaOf<"LoginBody">>()
    expectTypeOf<
      OpRequest<"save_draft_api_ui_v1_config_draft_put">
    >().toEqualTypeOf<SchemaOf<"DraftBody">>()
    // 契约里 /system/restart 没有请求体。
    expectTypeOf<
      OpRequest<"restart_probe_api_ui_v1_system_restart_post">
    >().toEqualTypeOf<never>()

    // @ts-expect-error password 在登录体里是必填
    const missingPassword: LoginInput = {}
    expect(missingPassword).toEqual({})
    // @ts-expect-error /config/validate 要求 content、revision 二选一
    const emptyValidate: ConfigValidateInput = {}
    expect(emptyValidate).toEqual({})
  })

  it("422 校验错误来自 HTTPValidationError", () => {
    expectTypeOf<ValidationErrorBody>().toHaveProperty("detail")
  })

  // W16：BFF 为这些端点补上 `response_model` 后，生成类型不再是自由 dict，
  // `types.ts` 里对应的 SessionProjection / OverviewProjection / Config*Projection
  // 已删除，响应类型直接派生 `OpOk<operation>`。
  it("会话端点 2xx 来自契约模型，四个端点共用同一份 SessionResponse", () => {
    expectTypeOf<
      IsFreeForm<OpOk<"session_info_api_ui_v1_auth_session_get">>
    >().toEqualTypeOf<false>()

    expectTypeOf<LoginResponse>().toEqualTypeOf<SessionResponse>()
    expectTypeOf<BootstrapResponse>().toEqualTypeOf<SessionResponse>()
    expectTypeOf<LogoutResponse>().toEqualTypeOf<SessionResponse>()

    expectTypeOf<SessionResponse["authenticated"]>().toEqualTypeOf<boolean>()
    expectTypeOf<SessionResponse["csrf_token"]>().toEqualTypeOf<
      string | null | undefined
    >()
    expectTypeOf<SessionResponse["expires_at"]>().toEqualTypeOf<
      number | null | undefined
    >()
  })

  it("GET /overview 2xx 来自契约模型，顶层字段都有具体类型", () => {
    expectTypeOf<
      IsFreeForm<OpOk<"overview_api_ui_v1_overview_get">>
    >().toEqualTypeOf<false>()

    expectTypeOf<OverviewResponse["generated_at_ms"]>().toEqualTypeOf<number>()
    expectTypeOf<OverviewResponse["cached"]>().toEqualTypeOf<boolean>()
    expectTypeOf<OverviewResponse["bff"]["version"]>().toEqualTypeOf<string>()
    expectTypeOf<OverviewResponse["bff"]["uptime_s"]>().toEqualTypeOf<number>()
    expectTypeOf<
      OverviewResponse["probe"]["available"]
    >().toEqualTypeOf<boolean>()
    expectTypeOf<
      OverviewResponse["system"]["degraded"]
    >().toEqualTypeOf<boolean>()
    expectTypeOf<
      OverviewResponse["sampler"]["interval_s"]
    >().toEqualTypeOf<number>()
  })

  it("配置端点 2xx 来自契约模型（草稿/校验/应用/回滚/历史版本）", () => {
    // `GET` 与 `PUT /config/draft` 共用 DraftResponse。
    expectTypeOf<
      OpOk<"save_draft_api_ui_v1_config_draft_put">
    >().toEqualTypeOf<ConfigDraft>()
    expectTypeOf<ConfigDraft["content"]>().toEqualTypeOf<string>()
    // 契约里草稿 `created_at` 是 epoch 毫秒，历史版本才是 ISO 字符串。
    expectTypeOf<ConfigDraft["created_at"]>().toEqualTypeOf<number>()

    expectTypeOf<ConfigValidationResult["valid"]>().toEqualTypeOf<boolean>()
    expectTypeOf<
      ConfigValidationResult["stderr_tail"]
    >().toEqualTypeOf<string>()

    expectTypeOf<ConfigApplyResult["draft_revision"]>().toEqualTypeOf<string>()
    expectTypeOf<ConfigApplyResult["path"]>().toEqualTypeOf<string>()
    // 回滚是独立模型（多一个 rolled_back_from，没有 draft_revision）。
    expectTypeOf<
      ConfigRollbackResult["rolled_back_from"]
    >().toEqualTypeOf<string>()

    expectTypeOf<ConfigRevisionsResponse["active"]>().toEqualTypeOf<string>()
    expectTypeOf<
      ConfigRevisionsResponse["revisions"][number]["created_at"]
    >().toEqualTypeOf<string>()
  })

  it("未建模端点仍然回落到 UI 侧投影（BFF 补模型后再删）", () => {
    // `GET /config`、`/settings`、`/rules*`、`/logs`、`/stats/history`、
    // `/system/restart` 还没有 response_model，2xx 仍是自由 dict，`SchemaOr` 继续
    // 使用 types.ts 里的手写投影；等这些端点有了模型，下面两行会失败，提醒删除投影。
    expectTypeOf<
      IsFreeForm<OpOk<"effective_config_api_ui_v1_config_get">>
    >().toEqualTypeOf<true>()
    expectTypeOf<EffectiveConfigResponse>().toEqualTypeOf<
      EffectiveConfigProjection
    >()
  })
})
