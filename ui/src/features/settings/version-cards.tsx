import type { ReactNode } from "react"
import { useMutation, useQueryClient } from "@tanstack/react-query"
import {
  CircleAlertIcon,
  PackageCheckIcon,
  RefreshCwIcon,
  TriangleAlertIcon,
  ZapIcon,
} from "lucide-react"

import { errorMessage } from "@/api/client"
import { overviewQueryKey } from "@/api/overview"
import { checkZeekEngine, useVersionQuery } from "@/api/version"
import type { Capability, EngineInfo, VersionResponse } from "@/api/types"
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
import { Skeleton } from "@/components/ui/skeleton"
import { Spinner } from "@/components/ui/spinner"
import { formatNumber, formatTime } from "@/lib/format"

/**
 * 设置页的版本卡（T-41 的 BFF 侧）：`GET /version` 对 probe 掉线 / helper 不可用
 * 仍是 200，所以这里只把“某一段不可用”降级成徽标与说明，不整卡报错。
 */

/** `error` 在契约里是自由 dict（`{[key: string]: unknown}`），防御式取 code/message。 */
function versionErrorDetail(
  error: { [key: string]: unknown } | null | undefined
): string | null {
  if (!error) {
    return null
  }
  const code = typeof error.code === "string" ? error.code : null
  const message = typeof error.message === "string" ? error.message : null
  if (!code && !message) {
    return null
  }
  if (code && message) {
    return `${code} · ${message}`
  }
  return code ?? message
}

function VersionRow({
  label,
  value,
  badge,
}: {
  label: string
  value: string
  badge?: ReactNode
}) {
  return (
    <div className="flex items-baseline justify-between gap-3">
      <dt className="text-muted-foreground">{label}</dt>
      <dd className="flex min-w-0 items-center gap-2 text-right">
        {badge}
        <span className="truncate font-medium">{value}</span>
      </dd>
    </div>
  )
}

function VersionBody({ data }: { data: VersionResponse }) {
  const { bff, probe, helper, connector } = data
  const probeError = versionErrorDetail(probe.error)
  const helperError = versionErrorDetail(helper.error)
  const degraded = !probe.reachable || !helper.available

  return (
    <div className="flex flex-col gap-3">
      <dl className="flex flex-col gap-2 text-sm">
        <VersionRow label="BFF" value={`${bff.version} · ${bff.phase}`} />
        <VersionRow label="BFF 契约" value={bff.contract} />
        <VersionRow
          label="probe"
          value={probe.version ?? (probe.reachable ? "未上报" : "不可达")}
          badge={
            <Badge variant={probe.reachable ? "default" : "destructive"}>
              {probe.reachable ? "可达" : "不可达"}
            </Badge>
          }
        />
        <VersionRow label="probe 契约" value={probe.contract ?? "—"} />
        <VersionRow
          label="helper"
          value={helper.version ?? (helper.available ? "未上报" : "不可用")}
          badge={
            <Badge variant={helper.available ? "default" : "destructive"}>
              {helper.available ? "可用" : "不可用"}
            </Badge>
          }
        />
        <VersionRow
          label="helper 看到的 probe 版本"
          value={helper.probe_version ?? "—"}
        />
        <VersionRow
          label="升级动作（helper）"
          value={
            helper.upgrade_enabled === true
              ? "已开启"
              : helper.upgrade_enabled === false
                ? "未开启"
                : "未上报"
          }
          badge={
            helper.upgrade_enabled === true ? null : (
              <Badge variant="outline">
                {helper.upgrade_enabled === false
                  ? "upgrade_enabled=false"
                  : "—"}
              </Badge>
            )
          }
        />
        <VersionRow
          label="connector"
          value={connector.version ?? "—"}
          badge={<Badge variant="outline">未暴露</Badge>}
        />
      </dl>
      <p className="text-xs text-muted-foreground">
        connector 版本：{connector.reason}
      </p>
      {degraded ? (
        <Alert>
          <TriangleAlertIcon />
          <AlertTitle>部分组件不可用，已降级展示</AlertTitle>
          <AlertDescription>
            <ul className="flex flex-col gap-1">
              {!probe.reachable ? (
                <li>probe：{probeError ?? "不可达（probe_unreachable）"}</li>
              ) : null}
              {!helper.available ? (
                <li>helper：{helperError ?? "不可用（helper_unavailable）"}</li>
              ) : null}
            </ul>
          </AlertDescription>
        </Alert>
      ) : null}
    </div>
  )
}

export function VersionCard() {
  const versionQuery = useVersionQuery()

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <PackageCheckIcon className="size-4" />
          组件版本
        </CardTitle>
        <CardDescription>
          BFF / probe / helper 三方版本；任一侧不可用只降级展示，不影响整页。
        </CardDescription>
      </CardHeader>
      <CardContent>
        {versionQuery.isPending ? (
          <div className="flex flex-col gap-2">
            {Array.from({ length: 5 }).map((_, index) => (
              <Skeleton key={index} className="h-5 w-full" />
            ))}
          </div>
        ) : versionQuery.isError ? (
          <Alert variant="destructive">
            <CircleAlertIcon />
            <AlertTitle>版本信息加载失败</AlertTitle>
            <AlertDescription className="flex flex-col gap-2">
              <span>{errorMessage(versionQuery.error)}</span>
              <Button
                variant="outline"
                size="sm"
                className="self-start"
                onClick={() => void versionQuery.refetch()}
              >
                <RefreshCwIcon data-icon="inline-start" />
                重试
              </Button>
            </AlertDescription>
          </Alert>
        ) : (
          <VersionBody data={versionQuery.data} />
        )}
      </CardContent>
    </Card>
  )
}

function EngineInfoRows({ engine }: { engine: EngineInfo }) {
  const state = engine.state ?? "unknown"
  return (
    <dl className="flex flex-col gap-2 text-sm">
      <VersionRow label="引擎" value={engine.engine ?? "zeek"} />
      <VersionRow
        label="状态"
        value={state}
        badge={
          <Badge variant={engine.available ? "default" : "destructive"}>
            {engine.available ? "可用" : "不可用"}
          </Badge>
        }
      />
      <VersionRow
        label="veth / peer"
        value={`${engine.veth ?? "—"} / ${engine.peer ?? "—"}`}
      />
      <VersionRow label="详情" value={engine.detail ?? "—"} />
      <VersionRow label="有效 MTU" value={formatNumber(engine.effective_mtu)} />
      <VersionRow label="MTU 错误" value={formatNumber(engine.mtu_errors)} />
      <VersionRow label="检查时间" value={formatTime(engine.checked_at_ms)} />
    </dl>
  )
}

/**
 * 引擎自检：`POST /engines/zeek/check` 触发的是一次同步 `check_once()`，
 * 会更新 probe 侧的引擎状态，所以成功后刷新概览（引擎卡/统计卡都在里面）。
 */
export function EngineCheckCard({
  capability,
}: {
  capability: Capability | undefined
}) {
  const queryClient = useQueryClient()
  const available = capability?.available === true
  const requires = capability?.requires ?? "设置页未声明 engine_check 能力"
  const mutation = useMutation({
    mutationFn: checkZeekEngine,
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: overviewQueryKey })
    },
  })
  const engine = mutation.data?.engines?.[0]
  const checkedAt = mutation.data?.checked_at_ms

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <ZapIcon className="size-4" />
          引擎自检
        </CardTitle>
        <CardDescription>
          对 zeek veth 链路执行一次 probe 的
          check_once()；成功后刷新概览里的引擎数据。
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        <Button
          size="sm"
          className="self-start"
          disabled={!available || mutation.isPending}
          title={available ? undefined : requires}
          onClick={() => mutation.mutate()}
        >
          {mutation.isPending ? (
            <Spinner data-icon="inline-start" />
          ) : (
            <ZapIcon data-icon="inline-start" />
          )}
          检查 zeek 引擎
        </Button>
        {available ? null : (
          <p className="text-xs text-muted-foreground">
            未开放：依赖 {requires}
          </p>
        )}
        {mutation.isError ? (
          <Alert variant="destructive">
            <CircleAlertIcon />
            <AlertTitle>引擎自检失败</AlertTitle>
            <AlertDescription>{errorMessage(mutation.error)}</AlertDescription>
          </Alert>
        ) : null}
        {engine ? (
          <>
            <EngineInfoRows engine={engine} />
            {checkedAt ? (
              <p className="text-xs text-muted-foreground">
                自检返回的检查时间：{formatTime(checkedAt)}
              </p>
            ) : null}
          </>
        ) : null}
      </CardContent>
    </Card>
  )
}
