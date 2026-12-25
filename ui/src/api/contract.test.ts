import { describe, expect, expectTypeOf, it } from "vitest"

import type {
  ApiPathArg,
  OpOk,
  OpRequest,
  SchemaOf,
  ValidationErrorBody,
} from "@/api/contract"
import type {
  ConfigValidateInput,
  LoginInput,
  OverviewResponse,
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

  it("BFF 补上 response_model 后，这条断言会失败并提醒去掉 UI 侧投影", () => {
    // 现状：BFF 没有声明任何 response_model，生成类型退化成自由 dict。等某个端点
    // 有了模型，下面这行会报错 —— 那时把 types.ts 里对应的 *Projection 删掉、
    // 直接用 `OpOk<...>`，并删掉这条断言。
    expectTypeOf<OpOk<"overview_api_ui_v1_overview_get">>().toEqualTypeOf<{
      [key: string]: unknown
    }>()
    // 投影仍然可用（回落到它），保证页面在过渡期有字段可读。
    expectTypeOf<OverviewResponse["bff"]["version"]>().toEqualTypeOf<string>()
  })
})
