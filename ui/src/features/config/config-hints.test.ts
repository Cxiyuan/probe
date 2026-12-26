import { describe, expect, it } from "vitest"

import {
  configRiskHints,
  readConfigFacts,
} from "@/features/config/config-hints"

/**
 * contract-v1.5.0 的两个新配置段是「允许的错误组合」：`--check-config` 照样通过，
 * 页面只在编辑时把后果说清楚（不阻止保存）。
 */
describe("contract-v1.5.0 配置风险提示", () => {
  it("suricata.enabled=true 但 spool.handoff_enabled 不是 true → misconfigured 风险", () => {
    const content = JSON.stringify({
      capture: { interface: "eth1" },
      spool: { enabled: true, handoff_enabled: false },
      suricata: { enabled: true },
    })

    const hints = configRiskHints(content)
    expect(hints).toHaveLength(1)
    expect(hints[0].title).toBe("suricata.enabled 需要 spool.handoff_enabled")
    expect(hints[0].detail).toContain("misconfigured")
    expect(hints[0].detail).toContain("spool.handoff_enabled")
  })

  it("handoff_enabled=true 时没有 suricata 提示", () => {
    const content = JSON.stringify({
      spool: { handoff_enabled: true },
      suricata: { enabled: true },
    })
    expect(configRiskHints(content)).toEqual([])
  })

  it("control_business=false 提示只观测、不会停业务", () => {
    const content = JSON.stringify({
      connector_state: { enabled: true, control_business: false },
    })
    const hints = configRiskHints(content)
    expect(hints).toHaveLength(1)
    expect(hints[0].title).toBe("connector 只观测，不会停业务")
    expect(hints[0].detail).toContain("control_enabled=false")
  })

  it("connector_state.enabled=false 时优先提示观测已关闭", () => {
    const content = JSON.stringify({
      connector_state: { enabled: false, control_business: false },
    })
    const hints = configRiskHints(content)
    expect(hints).toHaveLength(1)
    expect(hints[0].title).toBe("connector 状态观测已关闭")
  })

  it("默认/缺失新段或非法 JSON 不误报", () => {
    expect(configRiskHints(null)).toEqual([])
    expect(configRiskHints("")).toEqual([])
    expect(configRiskHints("{ not json")).toEqual([])
    expect(configRiskHints(JSON.stringify(["array"]))).toEqual([])
    // 缺省 = 契约默认值（connector 控制开启、suricata 关闭）。
    expect(configRiskHints(JSON.stringify({ capture: {} }))).toEqual([])
  })

  it("readConfigFacts 只认布尔值，不把字符串当真", () => {
    const facts = readConfigFacts(
      JSON.stringify({
        connector_state: { enabled: "true", control_business: true },
        suricata: { enabled: "false" },
      })
    )
    expect(facts).not.toBeNull()
    expect(facts?.connectorEnabled).toBeNull()
    expect(facts?.controlBusiness).toBe(true)
    expect(facts?.suricataEnabled).toBe(false)
  })
})
