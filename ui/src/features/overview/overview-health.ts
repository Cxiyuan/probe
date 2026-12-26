/**
 * 概览页的业务态/模块卡展示规则（contract-v1.5.0 / W26）。
 *
 * 这里只做「契约字段 → 徽标/文案」的纯函数映射，方便单测；页面本身只负责布局。
 * 三条硬约束：
 * - 业务态只认顶层 `business`（v1.5），`stats.business` 仅在 health 缺该块时兜底；
 * - `modules.capture.state` / `modules.flow.state` 是 legacy 固定 `running`，展示真实
 *   状态必须用 `runtime_state`（Kafka C 时业务 stopped，legacy 字段仍为 running）；
 * - `modules.kafka` 是 connector 控制状态的派生值，**不是** broker 探活，UI 必须标注。
 */
import type {
  BusinessPayload,
  BusinessState,
  CaptureModule,
  ConnectorModule,
  FlowModule,
  HealthPayload,
  KafkaModule,
  ModulesPayload,
  SpoolModule,
  StatsPayload,
  SuricataModule,
  ZeekModule,
} from "@/api/types"

/** `Badge` 的 variant（与 `components/ui/badge.tsx` 的 cva 保持一致）。 */
export type BadgeVariant = "default" | "secondary" | "destructive" | "outline"

/** 展示语气：正常 / 过渡或降级 / 预期停止或未启用 / 故障。 */
export type ModuleTone = "ok" | "warn" | "muted" | "bad"

const TONE_VARIANT: Record<ModuleTone, BadgeVariant> = {
  ok: "default",
  warn: "secondary",
  muted: "outline",
  bad: "destructive",
}

export function toneVariant(tone: ModuleTone): BadgeVariant {
  return TONE_VARIANT[tone]
}

/** 契约里出现过的状态 → 语气。未知状态按“过渡/诊断”处理，不冒充正常。 */
const STATE_TONE: Record<string, ModuleTone> = {
  // 正常
  running: "ok",
  available: "ok",
  active: "ok",
  normal: "ok",
  A: "ok",
  // 过渡 / 降级 / 需要关注
  starting: "warn",
  stopping: "warn",
  degraded: "warn",
  peer_down: "warn",
  stale: "warn",
  disk_low: "warn",
  write_error: "warn",
  // 预期内的“已停止 / 未启用”（业务停止时 capture/spool/suricata 都会走到这里）
  stopped: "muted",
  disabled: "muted",
  unknown: "muted",
  not_configured: "muted",
  // 故障
  unavailable: "bad",
  misconfigured: "bad",
  local_missing: "bad",
  C: "bad",
}

export function stateTone(state: string | null | undefined): ModuleTone {
  if (!state) {
    return "muted"
  }
  return STATE_TONE[state] ?? "warn"
}

// ——— 业务态 ———

const BUSINESS_LABEL: Record<BusinessState, string> = {
  running: "运行中",
  stopped: "已停止",
  stopping: "停止中",
  starting: "启动中",
  unknown: "未知",
}

/** 契约 §3 规定的徽标映射：running→默认、stopped/stopping→destructive、starting→secondary、unknown→outline。 */
export function businessVariant(state: BusinessState): BadgeVariant {
  switch (state) {
    case "running":
      return "default"
    case "stopped":
    case "stopping":
      return "destructive"
    case "starting":
      return "secondary"
    default:
      return "outline"
  }
}

export function businessLabel(state: BusinessState): string {
  return BUSINESS_LABEL[state]
}

/** probe 回什么就认什么；不在状态机里的值降级为 unknown，而不是当成 running。 */
export function normalizeBusinessState(
  value: string | null | undefined
): BusinessState {
  switch (value) {
    case "running":
    case "stopping":
    case "stopped":
    case "starting":
      return value
    default:
      return "unknown"
  }
}

/**
 * 取业务态：优先 `health.business`（v1.5 顶层），其次 `stats.business`（同形状），
 * 两者都没有说明是 v1.4 旧 probe —— 返回 null，页面不渲染业务徽标（不猜状态）。
 */
export function resolveBusiness(
  health: HealthPayload | null,
  stats: StatsPayload | null
): BusinessPayload | null {
  return health?.business ?? stats?.business ?? null
}

// ——— 模块卡字段 ———

export function captureRuntimeState(
  capture: CaptureModule | null | undefined
): string | undefined {
  // legacy `state` 在 stopped/starting/stopping 下仍固定 running，只有 `runtime_state`
  // 反映业务状态机；旧 probe 没有 runtime_state 时才退回 legacy 字段。
  return capture?.runtime_state ?? capture?.state
}

export function flowRuntimeState(
  flow: FlowModule | null | undefined
): string | undefined {
  return flow?.runtime_state ?? flow?.state
}

export function spoolState(
  spool: SpoolModule | null | undefined
): string | undefined {
  if (!spool) {
    return undefined
  }
  if (!spool.enabled) {
    return "disabled"
  }
  if (spool.degraded) {
    return "degraded"
  }
  if (spool.state) {
    return spool.state
  }
  return spool.running ? "running" : "stopped"
}

export function zeekState(
  zeek: ZeekModule | null | undefined
): string | undefined {
  if (!zeek) {
    return undefined
  }
  return zeek.state ?? (zeek.available ? "available" : undefined)
}

export function connectorState(
  connector: ConnectorModule | null | undefined
): string | undefined {
  if (!connector) {
    return undefined
  }
  // `connector_state.enabled=false` 时 probe 报 state=unknown（不读状态文件）。
  if (connector.enabled === false) {
    return "unknown"
  }
  return connector.state ?? "unknown"
}

export function kafkaState(
  kafka: KafkaModule | null | undefined
): string | undefined {
  return kafka?.state
}

export function suricataState(
  suricata: SuricataModule | null | undefined
): string | undefined {
  if (!suricata) {
    return undefined
  }
  if (suricata.enabled === false && !suricata.state) {
    return "disabled"
  }
  return suricata.state
}

/**
 * 模块卡统一取模块 + `stats` 里的控制态兜底：`modules.connector`/`modules.kafka`
 * 在 health 里缺失时，`stats.connector`/`stats.kafka` 是同一份数据的摘要。
 */
export function resolveModules(
  health: HealthPayload | null,
  stats: StatsPayload | null
): ModulesPayload | null {
  const modules = health?.modules ?? null
  const connector = modules?.connector ?? stats?.connector ?? null
  const kafka = modules?.kafka ?? stats?.kafka ?? null
  if (!modules && !connector && !kafka) {
    return null
  }
  return {
    ...modules,
    ...(connector ? { connector } : {}),
    ...(kafka ? { kafka } : {}),
  }
}

/**
 * 业务态摘要（Alert 用）：只在“非 running / 仅观测 / 有恢复错误”时提示，
 * running 且接管正常时不打扰用户。
 */
export interface BusinessNotice {
  tone: "destructive" | "default"
  title: string
  detail: string
}

export function businessNotice(
  business: BusinessPayload
): BusinessNotice | null {
  const state = normalizeBusinessState(business.state)
  const observedOnly = business.control_enabled === false
  const hasError = Boolean(business.last_error)
  if (state === "running" && !observedOnly && !hasError) {
    return null
  }

  const title =
    state === "stopped"
      ? business.reason === "kafka_unavailable"
        ? "业务已停止（connector 报告 Kafka C）"
        : "业务已停止"
      : state === "stopping"
        ? "业务停止中"
        : state === "starting"
          ? "业务启动中"
          : state === "running"
            ? "业务运行中"
            : "业务状态未知"

  const parts: string[] = []
  if (business.reason) {
    parts.push(`原因：${business.reason}`)
  }
  if (state === "running") {
    parts.push("probe 业务状态机运行中")
  }
  if (observedOnly) {
    parts.push("仅观测/未接管：control_business 关闭，probe 不执行停/恢复动作")
  }
  if (business.last_error) {
    parts.push(`最近错误：${business.last_error}`)
  }

  return {
    tone:
      state === "stopped" || state === "stopping" ? "destructive" : "default",
    title,
    detail: parts.join(" · "),
  }
}
