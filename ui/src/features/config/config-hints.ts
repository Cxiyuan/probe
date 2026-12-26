/**
 * contract-v1.5.0 配置段的风险提示（纯函数，便于单测）。
 *
 * 两个新段都是**允许的错误组合**：`--check-config` 会通过，probe 也能启动，
 * 只是健康态/控制行为与直觉不同。所以页面不阻止保存，只在编辑时把后果说清楚。
 */

export interface ConfigHint {
  tone: "warning" | "info"
  title: string
  detail: string
}

interface ConfigFacts {
  suricataEnabled: boolean
  handoffEnabled: boolean
  connectorEnabled: boolean | null
  controlBusiness: boolean | null
}

function asRecord(value: unknown): Record<string, unknown> | null {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    return null
  }
  return value as Record<string, unknown>
}

function boolOrNull(value: unknown): boolean | null {
  return typeof value === "boolean" ? value : null
}

/** 取 v1.5 风险提示需要的字段；JSON 非法/不是对象时返回 null（不误报）。 */
export function readConfigFacts(content: string | null): ConfigFacts | null {
  if (content === null || content.trim() === "") {
    return null
  }
  let parsed: unknown
  try {
    parsed = JSON.parse(content) as unknown
  } catch {
    return null
  }
  const root = asRecord(parsed)
  if (!root) {
    return null
  }
  const suricata = asRecord(root.suricata)
  const spool = asRecord(root.spool)
  const connector = asRecord(root.connector_state)
  return {
    // 字段缺省时用契约里的默认值：suricata.enabled=false、handoff_enabled=false。
    suricataEnabled: boolOrNull(suricata?.enabled) === true,
    handoffEnabled: boolOrNull(spool?.handoff_enabled) === true,
    // connector_state 缺省 = 默认段（enabled=true / control_business=true），不提示。
    connectorEnabled: boolOrNull(connector?.enabled),
    controlBusiness: boolOrNull(connector?.control_business),
  }
}

/** 按严重程度返回提示；空数组表示当前正文没有需要提醒的组合。 */
export function configRiskHints(content: string | null): ConfigHint[] {
  const facts = readConfigFacts(content)
  if (!facts) {
    return []
  }
  const hints: ConfigHint[] = []
  if (facts.suricataEnabled && !facts.handoffEnabled) {
    hints.push({
      tone: "warning",
      title: "suricata.enabled 需要 spool.handoff_enabled",
      detail:
        "当前启用了 Suricata sidecar，但 spool.handoff_enabled 不是 true：--check-config 仍会通过，健康会报 modules.suricata.state=misconfigured，sidecar 拿不到数据。",
    })
  }
  if (facts.connectorEnabled === false) {
    hints.push({
      tone: "warning",
      title: "connector 状态观测已关闭",
      detail:
        "connector_state.enabled=false：probe 不读状态文件，健康报 unknown，Kafka C 也不会停业务。",
    })
  } else if (facts.controlBusiness === false) {
    hints.push({
      tone: "warning",
      title: "connector 只观测，不会停业务",
      detail:
        "connector_state.control_business=false：收到 Kafka C 时只展示 connector 状态，不会停 capture/spool（health.business.control_enabled=false）。",
    })
  }
  return hints
}
