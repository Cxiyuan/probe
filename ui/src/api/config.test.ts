import { describe, expect, it } from "vitest"

import { ApiError } from "@/api/client"
import { isApplyBusy, isRevisionConflict } from "@/api/config"

/**
 * W27 P2 #7：`revision_conflict` 只能由错误码或 `detail.helper_code` 判定。
 * 以前 `status===409` 也算冲突，会把 helper 的 `apply_busy`（同样是 409
 * helper_error）误报成“活动版本已变化”，让用户去重新确认一个没变化的版本。
 */
describe("配置错误分类", () => {
  it("revision_conflict 只认错误码或 detail.helper_code", () => {
    expect(isRevisionConflict(new ApiError(409, "revision_conflict", "冲突"))).toBe(
      true
    )
    expect(
      isRevisionConflict(
        new ApiError(409, "helper_error", "冲突", {
          helper_code: "revision_conflict",
        })
      )
    ).toBe(true)
    // 409 但不是冲突：不能按冲突处理。
    expect(
      isRevisionConflict(
        new ApiError(409, "helper_error", "忙", { helper_code: "apply_busy" })
      )
    ).toBe(false)
    expect(isRevisionConflict(new ApiError(409, "helper_error", "忙"))).toBe(false)
    expect(isRevisionConflict(new ApiError(400, "invalid_argument", "参数"))).toBe(
      false
    )
    expect(isRevisionConflict(new Error("network down"))).toBe(false)
  })

  it("apply_busy 单独识别为可重试的 helper 忙", () => {
    expect(
      isApplyBusy(
        new ApiError(409, "helper_error", "忙", { helper_code: "apply_busy" })
      )
    ).toBe(true)
    // BFF 已经映射成 helper_error，没有 detail 时无法确认是 busy。
    expect(isApplyBusy(new ApiError(409, "helper_error", "忙"))).toBe(false)
    expect(isApplyBusy(new ApiError(409, "revision_conflict", "冲突"))).toBe(false)
    expect(isApplyBusy(new Error("network down"))).toBe(false)
  })
})
