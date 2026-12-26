import { useState } from "react"
import { useMutation, useQueryClient } from "@tanstack/react-query"
import {
  KeyRoundIcon,
  LockKeyholeIcon,
  RefreshCwIcon,
  SettingsIcon,
} from "lucide-react"
import { toast } from "sonner"

import { errorMessage, setCsrfToken } from "@/api/client"
import { sessionQueryKey } from "@/api/session"
import { changePassword, useSettingsQuery } from "@/api/settings"
import { versionQueryKey } from "@/api/version"
import type { Capability } from "@/api/types"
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
  Empty,
  EmptyDescription,
  EmptyHeader,
  EmptyTitle,
} from "@/components/ui/empty"
import {
  Field,
  FieldDescription,
  FieldError,
  FieldGroup,
  FieldLabel,
} from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { Separator } from "@/components/ui/separator"
import { Skeleton } from "@/components/ui/skeleton"
import { Spinner } from "@/components/ui/spinner"
import { formatDuration, formatNumber, formatTime } from "@/lib/format"

import { EngineCheckCard, VersionCard } from "./version-cards"

const CAPABILITY_LABELS: Record<string, string> = {
  change_password: "修改管理口令",
  view_config: "查看生效配置",
  edit_config: "编辑探针配置",
  apply_config: "应用配置 / 回滚",
  restart_probe: "重启探针",
  engine_check: "引擎安全重试",
  logs_stream: "日志实时尾随",
  audit: "操作审计",
  version: "组件版本清单",
  upgrade: "升级 probe",
  pcap_diagnostics: "pcap 诊断会话",
}

function InfoRow({ label, value }: { label: string; value: string }) {
  return (
    <div className="flex items-baseline justify-between gap-3">
      <dt className="text-muted-foreground">{label}</dt>
      <dd className="truncate text-right font-medium">{value}</dd>
    </div>
  )
}

function CapabilityRow({ capability }: { capability: Capability }) {
  return (
    <div className="flex items-start justify-between gap-4 border-b py-3 last:border-b-0">
      <div className="flex flex-col gap-1">
        <span className="text-sm font-medium">
          {CAPABILITY_LABELS[capability.id] ?? capability.id}
        </span>
        {capability.available ? (
          capability.path ? (
            <code className="font-mono text-xs text-muted-foreground">
              {capability.path}
            </code>
          ) : null
        ) : (
          <span className="text-xs text-muted-foreground">
            依赖：{capability.requires ?? "未说明"}
          </span>
        )}
      </div>
      <Badge variant={capability.available ? "default" : "outline"}>
        {capability.available ? "已开放" : "未开放"}
      </Badge>
    </div>
  )
}

function ChangePasswordCard({
  minLength,
  phase,
}: {
  minLength: number
  phase: string
}) {
  const queryClient = useQueryClient()
  const [current, setCurrent] = useState("")
  const [next, setNext] = useState("")
  const [confirm, setConfirm] = useState("")

  const mismatch = confirm.length > 0 && next !== confirm
  const tooShort = next.length > 0 && next.length < minLength
  const same = next.length > 0 && next === current

  const mutation = useMutation({
    mutationFn: () => changePassword(current, next),
    onSuccess: (payload) => {
      if (payload.csrf_token) {
        setCsrfToken(payload.csrf_token)
        queryClient.setQueryData(sessionQueryKey, {
          authenticated: true,
          username: payload.username,
          csrf_token: payload.csrf_token,
          expires_at: payload.expires_at,
          phase,
        })
      }
      toast.success("管理口令已更新", {
        description: `已吊销 ${payload.sessions_revoked} 个旧会话，请使用新口令重新登录其他浏览器。`,
      })
      void queryClient.invalidateQueries({ queryKey: ["settings"] })
      setCurrent("")
      setNext("")
      setConfirm("")
    },
    onError: (error) => {
      toast.error("修改口令失败", { description: errorMessage(error) })
    },
  })

  const canSubmit =
    current.length > 0 &&
    next.length >= minLength &&
    next === confirm &&
    next !== current &&
    !mutation.isPending

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <LockKeyholeIcon className="size-4" />
          修改管理口令
        </CardTitle>
        <CardDescription>
          成功后所有旧会话立即失效，并给当前浏览器下发新会话。
        </CardDescription>
      </CardHeader>
      <CardContent>
        <form
          className="flex flex-col gap-4"
          onSubmit={(event) => {
            event.preventDefault()
            if (canSubmit) {
              mutation.mutate()
            }
          }}
        >
          <FieldGroup>
            <Field>
              <FieldLabel htmlFor="current-password">当前口令</FieldLabel>
              <Input
                id="current-password"
                type="password"
                value={current}
                onChange={(event) => setCurrent(event.target.value)}
                autoComplete="current-password"
                required
              />
            </Field>
            <Field data-invalid={mismatch || tooShort ? true : undefined}>
              <FieldLabel htmlFor="new-password">新口令</FieldLabel>
              <Input
                id="new-password"
                type="password"
                value={next}
                onChange={(event) => setNext(event.target.value)}
                aria-invalid={mismatch || tooShort ? true : undefined}
                autoComplete="new-password"
                required
              />
              {tooShort ? (
                <FieldError>至少 {minLength} 位</FieldError>
              ) : (
                <FieldDescription>
                  至少 {minLength} 位，且不能与当前口令相同。
                </FieldDescription>
              )}
            </Field>
            <Field data-invalid={mismatch ? true : undefined}>
              <FieldLabel htmlFor="confirm-password">确认新口令</FieldLabel>
              <Input
                id="confirm-password"
                type="password"
                value={confirm}
                onChange={(event) => setConfirm(event.target.value)}
                aria-invalid={mismatch ? true : undefined}
                autoComplete="new-password"
                required
              />
              {mismatch ? <FieldError>两次输入不一致</FieldError> : null}
            </Field>
          </FieldGroup>
          {same ? (
            <p className="text-sm text-destructive">
              新口令不能与当前口令相同。
            </p>
          ) : null}
          <Button type="submit" disabled={!canSubmit} className="self-start">
            {mutation.isPending ? (
              <Spinner data-icon="inline-start" />
            ) : (
              <KeyRoundIcon data-icon="inline-start" />
            )}
            更新口令
          </Button>
        </form>
      </CardContent>
    </Card>
  )
}

export function SettingsPage() {
  const queryClient = useQueryClient()
  const settingsQuery = useSettingsQuery()

  if (settingsQuery.isPending) {
    return (
      <div className="flex flex-col gap-4">
        <Skeleton className="h-8 w-32" />
        <div className="grid gap-4 lg:grid-cols-2">
          {Array.from({ length: 4 }).map((_, index) => (
            <Skeleton key={index} className="h-48 w-full" />
          ))}
        </div>
      </div>
    )
  }

  if (settingsQuery.isError) {
    return (
      <Empty className="border">
        <EmptyHeader>
          <EmptyTitle>设置加载失败</EmptyTitle>
          <EmptyDescription>
            {errorMessage(settingsQuery.error)}
          </EmptyDescription>
        </EmptyHeader>
      </Empty>
    )
  }

  const settings = settingsQuery.data
  const engineCheckCapability = settings.capabilities.find(
    (capability) => capability.id === "engine_check"
  )

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight">设置</h1>
          <p className="text-sm text-muted-foreground">
            只读运行参数与能力矩阵；未开放项会显式给出依赖，不渲染空按钮。
          </p>
        </div>
        <Button
          variant="outline"
          size="sm"
          onClick={() => {
            void queryClient.invalidateQueries({ queryKey: ["settings"] })
            void queryClient.invalidateQueries({ queryKey: versionQueryKey })
          }}
        >
          <RefreshCwIcon data-icon="inline-start" />
          刷新
        </Button>
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>管理后台</CardTitle>
            <CardDescription>{settings.bff.contract}</CardDescription>
          </CardHeader>
          <CardContent>
            <dl className="flex flex-col gap-2 text-sm">
              <InfoRow label="版本" value={settings.bff.version} />
              <InfoRow label="阶段" value={settings.bff.phase} />
              <InfoRow
                label="运行时长"
                value={formatDuration(settings.bff.uptime_s * 1000)}
              />
              <InfoRow
                label="监听"
                value={`${settings.bff.host}:${settings.bff.port}`}
              />
              <InfoRow label="状态库" value={settings.bff.db_path} />
            </dl>
            <Separator className="my-3" />
            <p className="text-xs text-muted-foreground">
              生成于 {formatTime(settings.generated_at_ms)}
            </p>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>探针连接</CardTitle>
            <CardDescription>{settings.probe.unit}</CardDescription>
          </CardHeader>
          <CardContent>
            <dl className="flex flex-col gap-2 text-sm">
              <InfoRow label="probe URL" value={settings.probe.base_url} />
              <InfoRow label="API 范围" value={settings.probe.api_scope} />
              <InfoRow label="probe 鉴权" value={settings.probe.probe_auth} />
              <InfoRow
                label="会话周期"
                value={formatDuration(settings.security.session_ttl_s * 1000)}
              />
              <InfoRow
                label="活动会话"
                value={formatNumber(settings.security.active_sessions)}
              />
            </dl>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>安全</CardTitle>
            <CardDescription>管理员与 Cookie</CardDescription>
          </CardHeader>
          <CardContent>
            <dl className="flex flex-col gap-2 text-sm">
              <InfoRow
                label="管理员"
                value={settings.security.admin_username}
              />
              <InfoRow label="Cookie" value={settings.security.cookie_name} />
              <InfoRow
                label="Secure Cookie"
                value={settings.security.cookie_secure ? "是" : "否"}
              />
              <InfoRow
                label="口令最短长度"
                value={`${settings.security.min_password_len} 位`}
              />
            </dl>
            <div className="mt-3 flex items-center gap-2 text-sm">
              <span className="text-muted-foreground">口令状态</span>
              <Badge
                variant={
                  settings.security.password_initialized
                    ? "default"
                    : "destructive"
                }
              >
                {settings.security.password_initialized
                  ? "已初始化"
                  : "未初始化"}
              </Badge>
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>采样与日志</CardTitle>
            <CardDescription>
              采样 {settings.sampler.enabled ? "已启用" : "已禁用"}
            </CardDescription>
          </CardHeader>
          <CardContent>
            <dl className="flex flex-col gap-2 text-sm">
              <InfoRow
                label="采样间隔"
                value={`${settings.sampler.interval_s} 秒`}
              />
              <InfoRow
                label="内存保留"
                value={formatDuration(settings.sampler.retention_s * 1000)}
              />
              <InfoRow
                label="落库保留"
                value={formatDuration(
                  settings.sampler.persist_retention_s * 1000
                )}
              />
              <InfoRow
                label="样本（内存/落库）"
                value={`${settings.sampler.samples} / ${settings.sampler.persisted_samples}`}
              />
              <InfoRow
                label="日志来源"
                value={`${settings.logs.source} · ${settings.logs.unit}`}
              />
              <InfoRow
                label="日志上限"
                value={`${settings.logs.limit_max} 条 · q ≤ ${settings.logs.query_max_len} 字符`}
              />
            </dl>
          </CardContent>
        </Card>

        <VersionCard />

        <EngineCheckCard capability={engineCheckCapability} />
      </div>

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <SettingsIcon className="size-4" />
            能力矩阵
          </CardTitle>
          <CardDescription>
            未开放项依赖 probe 侧接口或 root helper；此处只展示，不提供假按钮。
          </CardDescription>
        </CardHeader>
        <CardContent>
          {settings.capabilities.length === 0 ? (
            <p className="text-sm text-muted-foreground">没有可用能力。</p>
          ) : (
            settings.capabilities.map((capability) => (
              <CapabilityRow key={capability.id} capability={capability} />
            ))
          )}
        </CardContent>
      </Card>

      <ChangePasswordCard
        minLength={settings.security.min_password_len}
        phase={settings.bff.phase}
      />
    </div>
  )
}
