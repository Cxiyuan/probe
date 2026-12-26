/**
 * 概览页的模块健康卡（contract-v1.5.0 `health.modules` / W26）。
 *
 * 每张卡只展示契约里存在的字段，缺失显示 “—”；状态徽标用契约的原始状态字符串，
 * 与 `探针版本` 卡里的 `active_state/sub_state` 风格一致，避免再造一套词表。
 *
 * 两个容易误读的字段：
 * - `capture`/`flow` 的 `state` 是 legacy 固定 `running`，卡上展示的是 `runtime_state`；
 * - `kafka` 是 connector 控制状态的**期望态**，不是 broker 探活，卡描述里明确标注。
 */
import type { ReactNode } from "react"

import type {
  CaptureModule,
  ConnectorModule,
  FlowModule,
  KafkaModule,
  ModulesPayload,
  SpoolHandoff,
  SpoolModule,
  SuricataModule,
  ZeekModule,
} from "@/api/types"
import { Badge } from "@/components/ui/badge"
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card"
import {
  Empty,
  EmptyDescription,
  EmptyHeader,
  EmptyTitle,
} from "@/components/ui/empty"
import {
  formatBytes,
  formatDuration,
  formatNumber,
  formatRelative,
} from "@/lib/format"

import {
  captureRuntimeState,
  connectorState,
  flowRuntimeState,
  kafkaState,
  spoolState,
  stateTone,
  suricataState,
  toneVariant,
  zeekState,
  type BadgeVariant,
} from "./overview-health"

const DASH = "—"

function ModuleRow({
  label,
  value,
  hint,
}: {
  label: string
  value: string
  hint?: string
}) {
  return (
    <div className="flex items-baseline justify-between gap-3">
      <dt className="shrink-0 text-muted-foreground">{label}</dt>
      <dd
        className="truncate text-right font-medium tabular-nums"
        title={hint ?? value}
      >
        {value}
      </dd>
    </div>
  )
}

function ModuleCard({
  id,
  title,
  state,
  tone,
  description,
  extra,
  children,
}: {
  id: string
  title: string
  state: string | undefined
  tone: ReturnType<typeof stateTone>
  description?: string
  extra?: ReactNode
  children: ReactNode
}) {
  return (
    <Card data-module={id}>
      <CardHeader>
        <CardTitle className="flex flex-wrap items-center justify-between gap-2">
          <span>
            {title}
            <span className="ml-1.5 font-mono text-xs font-normal text-muted-foreground">
              {id}
            </span>
          </span>
          <span className="flex items-center gap-1.5">
            {state ? (
              <Badge variant={toneVariant(tone)}>{state}</Badge>
            ) : (
              <Badge variant="outline">{DASH}</Badge>
            )}
            {extra}
          </span>
        </CardTitle>
        {description ? (
          <CardDescription className="text-xs">{description}</CardDescription>
        ) : null}
      </CardHeader>
      <CardContent>
        <dl className="flex flex-col gap-1.5 text-sm">{children}</dl>
      </CardContent>
    </Card>
  )
}

function enumBadge(
  value: boolean | undefined,
  yes: string,
  no: string
): { label: string; variant: BadgeVariant } {
  if (value === undefined) {
    return { label: DASH, variant: "outline" }
  }
  return { label: value ? yes : no, variant: value ? "outline" : "secondary" }
}

function handoffSummary(handoff: SpoolHandoff | null | undefined): string {
  if (!handoff) {
    return DASH
  }
  if (handoff.enabled === false) {
    return "未启用"
  }
  return `${formatNumber(handoff.linked_segments)}/${formatNumber(
    handoff.pending_links
  )} 段 · 错误 ${formatNumber(handoff.errors)}`
}

/** 合同里的 `age_ms` 经常不到 1 秒（fresh 状态文件），按毫秒显示而不是“0 秒”。 */
function ageText(ageMs: number | null | undefined): string {
  if (ageMs === undefined || ageMs === null) {
    return DASH
  }
  return ageMs < 1_000 ? `${formatNumber(ageMs)} 毫秒` : formatDuration(ageMs)
}

function CaptureCard({
  capture,
}: {
  capture: CaptureModule | null | undefined
}) {
  return (
    <ModuleCard
      id="capture"
      title="抓包"
      state={captureRuntimeState(capture)}
      tone={stateTone(captureRuntimeState(capture))}
      description="runtime_state 跟随业务状态机；state 是 legacy 固定值"
    >
      <ModuleRow label="接口" value={capture?.interface ?? DASH} />
      <ModuleRow
        label="已抓包"
        value={formatNumber(capture?.captured?.packets)}
      />
      <ModuleRow
        label="已接收"
        value={formatNumber(capture?.accepted?.packets)}
      />
      <ModuleRow
        label="队列丢弃"
        value={formatNumber(capture?.queue_drops?.packets)}
      />
      <ModuleRow
        label="过滤丢弃"
        value={formatNumber(capture?.filtered_out?.packets)}
      />
    </ModuleCard>
  )
}

function FlowCard({ flow }: { flow: FlowModule | null | undefined }) {
  return (
    <ModuleCard
      id="flow"
      title="流表"
      state={flowRuntimeState(flow)}
      tone={stateTone(flowRuntimeState(flow))}
      description="只在 capture 交付帧时工作"
    >
      <ModuleRow label="活跃流" value={formatNumber(flow?.active_flows)} />
      <ModuleRow
        label="deny cache"
        value={formatNumber(flow?.deny_cache_entries)}
      />
      <ModuleRow
        label="分片缓存"
        value={formatNumber(flow?.buffered_fragments)}
      />
      <ModuleRow
        label="分片丢弃"
        value={formatNumber(flow?.fragments?.dropped)}
      />
    </ModuleCard>
  )
}

function SpoolCard({ spool }: { spool: SpoolModule | null | undefined }) {
  const state = spoolState(spool)
  return (
    <ModuleCard
      id="spool"
      title="落盘"
      state={state}
      tone={stateTone(state)}
      description={
        spool?.degraded
          ? "degraded：磁盘/写入降级，按原因分开记账"
          : "pcap 段、保留与 sidecar 交接"
      }
      extra={
        spool?.handoff?.last_error ? (
          <Badge variant="destructive">handoff</Badge>
        ) : null
      }
    >
      <ModuleRow
        label="已用 / 上限"
        value={`${formatBytes(spool?.used_bytes)} / ${formatBytes(
          spool?.max_bytes
        )}`}
      />
      <ModuleRow
        label="段数"
        value={`${formatNumber(spool?.segment_count)} 段`}
      />
      <ModuleRow
        label="队列"
        value={`${formatNumber(spool?.queue_depth)} 条 · ${formatBytes(
          spool?.queue_bytes
        )}`}
      />
      <ModuleRow
        label="写入 / fsync 错误"
        value={`${formatNumber(spool?.write_errors)} / ${formatNumber(
          spool?.fsync_errors
        )}`}
      />
      <ModuleRow
        label="交接 linked/pending"
        value={handoffSummary(spool?.handoff)}
      />
    </ModuleCard>
  )
}

function ZeekCard({ zeek }: { zeek: ZeekModule | null | undefined }) {
  const state = zeekState(zeek)
  return (
    <ModuleCard
      id="zeek"
      title="Zeek 链路"
      state={state}
      tone={stateTone(state)}
      description="veth/peer 链路状态，不代表 Zeek 进程存活"
      extra={
        zeek?.available === false ? (
          <Badge variant="secondary">peer</Badge>
        ) : null
      }
    >
      <ModuleRow
        label="veth / peer"
        value={
          zeek?.local_veth || zeek?.peer_veth
            ? `${zeek?.local_veth ?? DASH} → ${zeek?.peer_veth ?? DASH}`
            : DASH
        }
      />
      <ModuleRow label="发送" value={formatNumber(zeek?.sent?.packets)} />
      <ModuleRow
        label="发送错误"
        value={formatNumber(zeek?.send_errors?.packets)}
      />
      <ModuleRow
        label="MTU 错误"
        value={formatNumber(zeek?.mtu_errors?.packets)}
      />
      <ModuleRow
        label="不可用丢弃"
        value={formatNumber(zeek?.unavailable_drops?.packets)}
      />
      <ModuleRow label="最近探测" value={formatRelative(zeek?.checked_at_ms)} />
    </ModuleCard>
  )
}

function ConnectorCard({
  connector,
}: {
  connector: ConnectorModule | null | undefined
}) {
  const state = connectorState(connector)
  return (
    <ModuleCard
      id="connector"
      title="connector"
      state={state}
      tone={stateTone(state)}
      description="connector 状态文件观测（A/C 由 connector 自己去抖）"
      extra={connector?.stale ? <Badge variant="secondary">stale</Badge> : null}
    >
      <ModuleRow label="上报状态" value={connector?.last_state ?? DASH} />
      <ModuleRow
        label="新鲜度"
        value={
          connector?.stale === undefined
            ? DASH
            : connector.stale
              ? "stale（缺少新鲜状态）"
              : "fresh"
        }
      />
      <ModuleRow label="年龄" value={ageText(connector?.age_ms)} />
      <ModuleRow
        label="epoch / pid"
        value={`${formatNumber(connector?.epoch)} / ${formatNumber(
          connector?.pid
        )}`}
      />
      <ModuleRow
        label="原因"
        value={connector?.reason || DASH}
        hint={connector?.reason ?? undefined}
      />
    </ModuleCard>
  )
}

function KafkaCard({ kafka }: { kafka: KafkaModule | null | undefined }) {
  const state = kafkaState(kafka)
  return (
    <ModuleCard
      id="kafka"
      title="Kafka"
      state={state}
      tone={stateTone(state)}
      description="期望态，非 broker 探活（由 connector 控制状态派生）"
      extra={<Badge variant="outline">期望态</Badge>}
    >
      <ModuleRow label="期望业务态" value={kafka?.business ?? DASH} />
      <ModuleRow label="来源" value={kafka?.source ?? DASH} />
      <ModuleRow
        label="派生"
        value={
          kafka?.derived === undefined ? DASH : kafka.derived ? "是" : "否"
        }
      />
    </ModuleCard>
  )
}

function SuricataCard({
  suricata,
}: {
  suricata: SuricataModule | null | undefined
}) {
  const state = suricataState(suricata)
  const enabled = enumBadge(suricata?.enabled, "已启用", "未启用")
  return (
    <ModuleCard
      id="suricata"
      title="Suricata 数据通路"
      state={state}
      tone={stateTone(state)}
      description={suricata?.detail || "只报告喂给 sidecar 的数据通路事实"}
      extra={<Badge variant={enabled.variant}>{enabled.label}</Badge>}
    >
      <ModuleRow
        label="交接 linked/pending"
        value={handoffSummary(suricata?.handoff)}
      />
      <ModuleRow
        label="容器"
        value={
          suricata?.container === "not_observed"
            ? "未观测"
            : (suricata?.container ?? DASH)
        }
      />
      <ModuleRow
        label="交接错误"
        value={formatNumber(suricata?.handoff?.errors)}
      />
    </ModuleCard>
  )
}

/**
 * 模块健康区：7 张卡（capture/flow/spool/zeek/connector/kafka/suricata）。
 * 一块数据都没有时返回空态，而不是渲染 7 张全是 “—” 的卡。
 */
export function OverviewModules({
  modules,
}: {
  modules: ModulesPayload | null
}) {
  if (
    !modules?.capture &&
    !modules?.flow &&
    !modules?.spool &&
    !modules?.zeek &&
    !modules?.suricata &&
    !modules?.connector &&
    !modules?.kafka
  ) {
    return (
      <Card>
        <CardContent>
          <Empty className="border-0">
            <EmptyHeader>
              <EmptyTitle>暂无模块健康数据</EmptyTitle>
              <EmptyDescription>
                probe 未提供 contract-v1.5.0 的
                modules（旧版本或尚无成功采样）。
              </EmptyDescription>
            </EmptyHeader>
          </Empty>
        </CardContent>
      </Card>
    )
  }

  return (
    <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
      <CaptureCard capture={modules.capture} />
      <FlowCard flow={modules.flow} />
      <SpoolCard spool={modules.spool} />
      <ZeekCard zeek={modules.zeek} />
      <ConnectorCard connector={modules.connector} />
      <KafkaCard kafka={modules.kafka} />
      <SuricataCard suricata={modules.suricata} />
    </div>
  )
}
