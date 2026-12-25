import { describe, expect, it } from "vitest"

import { formatBytes, formatDuration, formatNumber } from "./format"

describe("format", () => {
  it("格式化为本地分组数字", () => {
    expect(formatNumber(0)).toBe("0")
    expect(formatNumber(12884901)).toBe("12,884,901")
    expect(formatNumber(undefined)).toBe("—")
  })

  it("按 1024 进制约简字节", () => {
    expect(formatBytes(0)).toBe("0 B")
    expect(formatBytes(512)).toBe("512 B")
    expect(formatBytes(1024)).toBe("1.00 KiB")
    expect(formatBytes(1536)).toBe("1.50 KiB")
    expect(formatBytes(10 * 1024)).toBe("10.0 KiB")
    expect(formatBytes(100 * 1024)).toBe("100 KiB")
    expect(formatBytes(8 * 1024 ** 3)).toBe("8.00 GiB")
  })

  it("把毫秒格式化为中文时长", () => {
    expect(formatDuration(0)).toBe("0 秒")
    expect(formatDuration(65_000)).toBe("1 分 5 秒")
    expect(formatDuration(3_600_000)).toBe("1 小时 0 分")
    expect(formatDuration(90_000_000)).toBe("1 天 1 小时")
    expect(formatDuration(undefined)).toBe("—")
  })
})
