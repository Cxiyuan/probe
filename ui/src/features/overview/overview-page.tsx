import type { ComponentType } from "react"
import { useQueryClient } from "@tanstack/react-query"
import {
  ActivityIcon,
  CircleAlertIcon,
  FilterIcon,
  InboxIcon,
  RefreshCwIcon,
  SendIcon,
} from "lucide-react"
import { CartesianGrid, Line, LineChart, XAxis, YAxis } from "recharts"

import { useHistoryQuery, useOverviewQuery } from "@/api/overview"
import { errorMessage } from "@/api/client"
import type {
  EnginesPayload,
  HealthPayload,
  OverviewResponse,
  ProbeErrorInfo,
  StatsPayload,
} from "@/api/types"
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card"
import {
  ChartContainer,
  ChartTooltip,
  ChartTooltipContent,
  type ChartConfig,
} from "@/components/ui/chart"
import {
  Empty,
  EmptyContent,
  EmptyDescription,
  EmptyHeader,
  EmptyTitle,
} from "@/components/ui/empty"
import { Separator } from "@/components/ui/separator"
import { Skeleton } from "@/components/ui/skeleton"
import {
  formatBytes,
  formatClock,
  formatDuration,
  formatNumber,
  formatRelative,
  formatTime,
} from "@/lib/format"

const chartConfig = {
  pps: {
    label: "包/秒",
    color: "var(--chart-1)",
  },
} satisfies ChartConfig

/**
 * `probe.health/engines/stats/error` 在契约里还是自由 dict（`ProbeOverview` 未给这几块
 * 建模），概览页按 UI 视图读取已知字段；字段缺失仍是 undefined，展示逻辑不变。
 */
function probeView<T>(value: { [key: string]: unknown } | null | undefined) {
  return (value ?? null) as T | null
}

function StatCard({
  label,
  value,
  hint,
  icon: Icon,
}: {
  label: string
  value: string
  hint: string
  icon: ComponentType<{ className?: string }>
}) {
  return (
    <Card>
      <CardHeader>
        <CardDescription className="flex items-center gap-1.5">
          <Icon className="size-3.5" />
          {label}
        </CardDescription>
        <CardTitle className="text-2xl tabular-nums">{value}</CardTitle>
      </CardHeader>
      <CardContent>
        <p className="text-xs text-muted-foreground">{hint}</p>
      </CardContent>
    </Card>
  )
}

function InfoRow({ label, value }: { label: string; value: string }) {
  return (
    <div className="flex items-baseline justify-between gap-3">
      <dt className="text-muted-foreground">{label}</dt>
      <dd className="truncate text-right font-medium tabular-nums">{value}</dd>
    </div>
  )
}

function OverviewSkeleton() {
  return (
    <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-4">
      {Array.from({ length: 4 }).map((_, index) => (
        <Card key={index}>
          <CardHeader>
            <Skeleton className="h-3 w-16" />
            <Skeleton className="h-7 w-24" />
          </CardHeader>
          <CardContent>
            <Skeleton className="h-3 w-32" />
          </CardContent>
        </Card>
      ))}
    </div>
  )
}

function probeState(overview: OverviewResponse) {
  if (!overview.probe.available) {
    return {
      variant: "destructive" as const,
      label: "探针不可达",
    }
  }
  const engine = probeView<EnginesPayload>(overview.probe.engines)?.engines?.[0]
  if (engine?.state && engine.state !== "available") {
    return { variant: "secondary" as const, label: `引擎 ${engine.state}` }
  }
  return { variant: "outline" as const, label: "运行中" }
}

export function OverviewPage() {
  const queryClient = useQueryClient()
  const overviewQuery = useOverviewQuery()
  const historyQuery = useHistoryQuery()

  if (overviewQuery.isPending) {
    return (
      <div className="flex flex-col gap-4">
        <Skeleton className="h-8 w-40" />
        <OverviewSkeleton />
        <Skeleton className="h-64 w-full" />
      </div>
    )
  }

  if (overviewQuery.isError) {
    return (
      <Empty className="border">
        <EmptyHeader>
          <EmptyTitle>无法加载概览</EmptyTitle>
          <EmptyDescription>
            {errorMessage(overviewQuery.error)}
          </EmptyDescription>
        </EmptyHeader>
        <EmptyContent>
          <Button
            variant="outline"
            onClick={() => void overviewQuery.refetch()}
          >
            重试
          </Button>
        </EmptyContent>
      </Empty>
    )
  }

  const overview = overviewQuery.data
  const health = probeView<HealthPayload>(overview.probe.health)
  const stats = probeView<StatsPayload>(overview.probe.stats)
  const probeError = probeView<ProbeErrorInfo>(overview.probe.error)
  const engineStats = stats?.engines?.[0]
  const state = probeState(overview)
  const samples = historyQuery.data?.samples ?? []
  const chartData = samples.map((sample) => ({
    ts_ms: sample.ts_ms,
    pps: sample.captured_pps_1s,
  }))
  const lastRate = stats?.rates?.captured?.last_1s

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight">概览</h1>
          <p className="text-sm text-muted-foreground">
            探针实时状态与采样趋势 · 每 5 秒刷新
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Badge variant={state.variant}>{state.label}</Badge>
          {overview.cached ? <Badge variant="secondary">缓存</Badge> : null}
          <Button
            variant="outline"
            size="sm"
            onClick={() => {
              void queryClient.invalidateQueries({ queryKey: ["overview"] })
              void queryClient.invalidateQueries({ queryKey: ["history"] })
            }}
          >
            <RefreshCwIcon data-icon="inline-start" />
            刷新
          </Button>
        </div>
      </div>

      {!overview.probe.available ? (
        <Alert variant="destructive">
          <CircleAlertIcon />
          <AlertTitle>探针 API 不可达</AlertTitle>
          <AlertDescription>
            {probeError?.code ?? "probe_unreachable"} ·{" "}
            {probeError?.message ?? "无法连接 probe"}
            。管理后台仍在运行，已隐藏探针实时数据。
          </AlertDescription>
        </Alert>
      ) : null}

      <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-4">
        <StatCard
          label="抓包"
          value={formatNumber(stats?.captured?.packets)}
          hint={`${formatBytes(stats?.captured?.bytes)} · ${formatNumber(
            lastRate?.packets
          )} pps`}
          icon={InboxIcon}
        />
        <StatCard
          label="命中规则"
          value={formatNumber(stats?.matched?.packets)}
          hint={`已过滤 ${formatNumber(stats?.filtered_out?.packets)} 包`}
          icon={FilterIcon}
        />
        <StatCard
          label="送入引擎"
          value={formatNumber(stats?.accepted?.packets)}
          hint={`队列丢弃 ${formatNumber(stats?.queue_drops?.packets)} 包`}
          icon={SendIcon}
        />
        <StatCard
          label="引擎发送"
          value={formatNumber(engineStats?.sent?.packets)}
          hint={`错误 ${formatNumber(engineStats?.send_errors?.packets)} · MTU ${formatNumber(
            engineStats?.mtu_errors?.packets
          )}`}
          icon={ActivityIcon}
        />
      </div>

      <Card>
        <CardHeader>
          <CardTitle>抓包速率</CardTitle>
          <CardDescription>
            最近 {historyQuery.data?.requested ?? "15m"} · 来源{" "}
            {historyQuery.data?.source === "sqlite" ? "落库采样" : "内存采样"}
          </CardDescription>
        </CardHeader>
        <CardContent>
          {historyQuery.isPending ? (
            <Skeleton className="h-60 w-full" />
          ) : chartData.length === 0 ? (
            <Empty className="border-0">
              <EmptyHeader>
                <EmptyTitle>暂无采样</EmptyTitle>
                <EmptyDescription>
                  采样器启动后每 5 秒记录一次；等待一个周期后再看。
                </EmptyDescription>
              </EmptyHeader>
            </Empty>
          ) : (
            <ChartContainer config={chartConfig} className="h-60 w-full">
              <LineChart data={chartData} margin={{ left: 0, right: 12 }}>
                <CartesianGrid vertical={false} />
                <XAxis
                  dataKey="ts_ms"
                  type="number"
                  domain={["dataMin", "dataMax"]}
                  tickLine={false}
                  axisLine={false}
                  tickMargin={8}
                  minTickGap={32}
                  tickFormatter={(value: unknown) => formatClock(Number(value))}
                />
                <YAxis
                  width={48}
                  tickLine={false}
                  axisLine={false}
                  tickFormatter={(value: unknown) =>
                    formatNumber(Number(value))
                  }
                />
                <ChartTooltip
                  cursor={false}
                  content={
                    <ChartTooltipContent
                      labelFormatter={(value: unknown) =>
                        formatTime(Number(value))
                      }
                    />
                  }
                />
                <Line
                  dataKey="pps"
                  type="monotone"
                  stroke="var(--color-pps)"
                  strokeWidth={2}
                  dot={false}
                  isAnimationActive={false}
                />
              </LineChart>
            </ChartContainer>
          )}
        </CardContent>
      </Card>

      <div className="grid gap-4 lg:grid-cols-3">
        <Card>
          <CardHeader>
            <CardTitle>探针版本</CardTitle>
            <CardDescription>{overview.probe.base_url}</CardDescription>
          </CardHeader>
          <CardContent>
            <dl className="flex flex-col gap-2 text-sm">
              <InfoRow label="probe 版本" value={health?.version ?? "—"} />
              <InfoRow label="契约" value={health?.contract ?? "—"} />
              <InfoRow
                label="运行时长"
                value={formatDuration(health?.uptime_ms)}
              />
              <InfoRow
                label="BFF 版本"
                value={`${overview.bff.version} (${overview.bff.phase})`}
              />
              <InfoRow
                label="BFF 运行时长"
                value={formatDuration(overview.bff.uptime_s * 1000)}
              />
            </dl>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>系统状态</CardTitle>
            <CardDescription>{overview.probe.unit}</CardDescription>
          </CardHeader>
          <CardContent>
            {overview.system.degraded ? (
              <Alert className="mb-3">
                <CircleAlertIcon />
                <AlertTitle>部分信息不可读</AlertTitle>
                <AlertDescription>
                  systemctl 或 /proc 不可用，对应字段显示为 “—”。
                </AlertDescription>
              </Alert>
            ) : null}
            <dl className="flex flex-col gap-2 text-sm">
              <InfoRow
                label="unit"
                value={
                  overview.system.unit
                    ? `${overview.system.unit.active_state}/${overview.system.unit.sub_state}`
                    : "—"
                }
              />
              <InfoRow
                label="PID"
                value={formatNumber(overview.system.process?.pid)}
              />
              <InfoRow
                label="重启次数"
                value={formatNumber(overview.system.unit?.restarts)}
              />
              <InfoRow
                label="线程"
                value={formatNumber(overview.system.process?.threads)}
              />
              <InfoRow
                label="RSS"
                value={formatBytes(overview.system.process?.rss_bytes)}
              />
            </dl>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>采样器</CardTitle>
            <CardDescription>
              每 {overview.sampler.interval_s}s 采样
            </CardDescription>
          </CardHeader>
          <CardContent>
            <dl className="flex flex-col gap-2 text-sm">
              <InfoRow
                label="内存样本"
                value={formatNumber(overview.sampler.samples)}
              />
              <InfoRow
                label="内存保留"
                value={formatDuration(overview.sampler.retention_s * 1000)}
              />
              <InfoRow
                label="落库保留"
                value={formatDuration(
                  overview.sampler.persist_retention_s * 1000
                )}
              />
              <InfoRow
                label="最近采样"
                value={formatRelative(overview.sampler.last_ts_ms)}
              />
              <InfoRow
                label="采样/落库错误"
                value={`${overview.sampler.errors} / ${overview.sampler.persist_errors}`}
              />
            </dl>
            <Separator className="my-3" />
            <p className="text-xs text-muted-foreground">
              页面生成于 {formatTime(overview.generated_at_ms)}
            </p>
          </CardContent>
        </Card>
      </div>
    </div>
  )
}
