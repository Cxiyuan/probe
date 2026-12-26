import { useState } from "react"
import { useMutation, useQueryClient } from "@tanstack/react-query"
import {
  CircleAlertIcon,
  FileCogIcon,
  RotateCcwIcon,
  SaveIcon,
  ShieldAlertIcon,
  ShieldCheckIcon,
  TriangleAlertIcon,
  ZapIcon,
} from "lucide-react"
import { toast } from "sonner"

import { errorMessage } from "@/api/client"
import {
  appliedButRestartFailed,
  applyConfig,
  configDraftQueryKey,
  configFailureDetail,
  configQueryKey,
  draftByteSize,
  hasRedactedToken,
  isApplyBusy,
  isHelperUnavailable,
  isHelperUnsupported,
  isRevisionConflict,
  MAX_DRAFT_BYTES,
  restartProbe,
  revisionTime,
  rollbackConfig,
  saveConfigDraft,
  shortRevision,
  sortRevisions,
  useConfigDraftQuery,
  useConfigRevisionsQuery,
  useEffectiveConfigQuery,
  validateConfig,
} from "@/api/config"
import { useSettingsQuery } from "@/api/settings"
import type {
  ConfigDraft,
  ConfigRevision,
  ConfigValidationResult,
  SettingsResponse,
} from "@/api/types"
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert"
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card"
import { Checkbox } from "@/components/ui/checkbox"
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
import { Skeleton } from "@/components/ui/skeleton"
import { Separator } from "@/components/ui/separator"
import { Spinner } from "@/components/ui/spinner"
import { Textarea } from "@/components/ui/textarea"
import { formatBytes, formatNumber } from "@/lib/format"

import { configRiskHints } from "./config-hints"

type Feedback = {
  tone: "error" | "warning"
  title: string
  detail: string
}

type ValidationView =
  | { kind: "result"; result: ConfigValidationResult }
  | { kind: "error"; title: string; detail: string }

type CapabilityItem = {
  id: string
  label: string
  requires: string
}

const CAPABILITY_LABELS: Record<string, string> = {
  edit_config: "编辑探针配置",
  apply_config: "应用配置 / 回滚",
  restart_probe: "重启探针",
}

const EMPTY_CAPABILITY_GATE: CapabilityItem[] = [
  {
    id: "edit_config",
    label: CAPABILITY_LABELS.edit_config,
    requires: "BFF /config/draft（未在设置页声明）",
  },
  {
    id: "apply_config",
    label: CAPABILITY_LABELS.apply_config,
    requires: "root helper /run/probe-helper.sock（未在设置页声明）",
  },
  {
    id: "restart_probe",
    label: CAPABILITY_LABELS.restart_probe,
    requires: "HELPER_ALLOW_RESTART=1（未在设置页声明）",
  },
]

function capabilityFrom(settings: SettingsResponse | undefined, id: string) {
  return settings?.capabilities.find((capability) => capability.id === id)
}

function gateFor(
  settings: SettingsResponse | undefined,
  id: string
): CapabilityItem | null {
  const capability = capabilityFrom(settings, id)
  if (capability?.available) {
    return null
  }
  return {
    id,
    label: CAPABILITY_LABELS[id] ?? id,
    requires:
      capability?.requires ??
      EMPTY_CAPABILITY_GATE.find((item) => item.id === id)?.requires ??
      "未说明",
  }
}

function DetailBlock({ text }: { text: string }) {
  return (
    <pre className="max-h-40 overflow-auto rounded-lg bg-muted p-2 font-mono text-xs break-words whitespace-pre-wrap">
      {text}
    </pre>
  )
}

function DraftCard({
  draft,
  templateAvailable,
  dirty,
  loadFailed,
}: {
  draft: Pick<ConfigDraft, "revision" | "size" | "created_at"> | null
  templateAvailable: boolean
  dirty: boolean
  loadFailed: boolean
}) {
  return (
    <Card>
      <CardHeader>
        <CardTitle>当前草稿</CardTitle>
        <CardDescription>
          草稿只存在 BFF SQLite，保存后才会成为可校验/可应用的版本。
        </CardDescription>
      </CardHeader>
      <CardContent>
        {draft ? (
          <dl className="flex flex-col gap-2 text-sm">
            <div className="flex items-baseline justify-between gap-3">
              <dt className="text-muted-foreground">revision</dt>
              <dd className="font-mono text-xs">
                {shortRevision(draft.revision)}
              </dd>
            </div>
            <div className="flex items-baseline justify-between gap-3">
              <dt className="text-muted-foreground">大小</dt>
              <dd>{formatBytes(draft.size)}</dd>
            </div>
            <div className="flex items-baseline justify-between gap-3">
              <dt className="text-muted-foreground">创建时间</dt>
              <dd className="text-xs">{revisionTime(draft.created_at)}</dd>
            </div>
            {dirty ? (
              <Badge variant="outline" className="self-start">
                有未保存改动
              </Badge>
            ) : null}
          </dl>
        ) : loadFailed ? (
          <p className="text-sm text-muted-foreground">
            草稿状态未知（加载失败）。重试成功前，不会用有效配置模板顶替草稿。
          </p>
        ) : (
          <p className="text-sm text-muted-foreground">
            {templateAvailable
              ? "还没有草稿；编辑器当前内容是有效配置模板，不会直接写入探针。"
              : "还没有草稿，也没有可用的有效配置模板。"}
          </p>
        )}
      </CardContent>
    </Card>
  )
}

function ValidationCard({ view }: { view: ValidationView | null }) {
  return (
    <Card>
      <CardHeader>
        <CardTitle>校验结果</CardTitle>
        <CardDescription>
          经 root helper 调用 probe 的 --check-config；退出码与 stderr
          尾部如下。
        </CardDescription>
      </CardHeader>
      <CardContent>
        {view === null ? (
          <p className="text-sm text-muted-foreground">尚未校验。</p>
        ) : view.kind === "result" ? (
          <div className="flex flex-col gap-2">
            <div className="flex flex-wrap items-center gap-2">
              <Badge variant={view.result.valid ? "default" : "destructive"}>
                {view.result.valid ? "通过" : "未通过"}
              </Badge>
              <span className="text-xs text-muted-foreground">
                exit {view.result.exit_code} · rev{" "}
                {shortRevision(view.result.revision)}
              </span>
            </div>
            {view.result.stderr_tail ? (
              <DetailBlock text={view.result.stderr_tail} />
            ) : view.result.valid ? (
              <p className="text-xs text-muted-foreground">stderr 为空。</p>
            ) : (
              <FieldError>校验未通过，但 helper 没有返回 stderr。</FieldError>
            )}
          </div>
        ) : (
          <Alert variant="destructive">
            <CircleAlertIcon />
            <AlertTitle>{view.title}</AlertTitle>
            <AlertDescription className="flex flex-col gap-2">
              <DetailBlock text={view.detail} />
            </AlertDescription>
          </Alert>
        )}
      </CardContent>
    </Card>
  )
}

function RevisionsCard({
  revisions,
  active,
  isPending,
  error,
  canRollback,
  rollbackPending,
  onRollback,
  onRetry,
}: {
  revisions: ConfigRevision[]
  active: string | null
  isPending: boolean
  error: unknown
  canRollback: boolean
  rollbackPending: boolean
  onRollback: (revision: ConfigRevision) => void
  onRetry: () => void
}) {
  return (
    <Card>
      <CardHeader>
        <CardTitle>历史版本</CardTitle>
        <CardDescription>
          active 是探针当前配置；回滚会把该版本重新写回并备份当前文件。
        </CardDescription>
      </CardHeader>
      <CardContent>
        {isPending ? (
          <div className="flex flex-col gap-2">
            {Array.from({ length: 3 }).map((_, index) => (
              <Skeleton key={index} className="h-12 w-full" />
            ))}
          </div>
        ) : error ? (
          <Alert variant="destructive">
            <CircleAlertIcon />
            <AlertTitle>历史版本加载失败</AlertTitle>
            <AlertDescription className="flex flex-col gap-2">
              <span>{configFailureDetail(error)}</span>
              <Button variant="outline" size="sm" onClick={onRetry}>
                重试
              </Button>
            </AlertDescription>
          </Alert>
        ) : revisions.length === 0 ? (
          <Empty className="border-0 p-0">
            <EmptyHeader>
              <EmptyTitle>还没有历史版本</EmptyTitle>
              <EmptyDescription>
                第一次应用配置后，helper 会在这里记录 revision。
              </EmptyDescription>
            </EmptyHeader>
          </Empty>
        ) : (
          <div className="flex max-h-80 flex-col divide-y overflow-y-auto">
            {revisions.map((revision) => {
              const isActive = revision.revision === active
              return (
                <div
                  key={revision.revision}
                  className="flex items-center justify-between gap-2 py-2 first:pt-0 last:pb-0"
                >
                  <div className="flex min-w-0 flex-col gap-1">
                    <div className="flex items-center gap-2">
                      <code
                        className="truncate font-mono text-xs"
                        title={revision.revision}
                      >
                        {shortRevision(revision.revision)}
                      </code>
                      {isActive ? <Badge>active</Badge> : null}
                    </div>
                    <span className="text-xs text-muted-foreground">
                      {formatBytes(revision.size)} ·{" "}
                      {revisionTime(revision.created_at)}
                    </span>
                  </div>
                  <Button
                    variant="outline"
                    size="sm"
                    aria-label={`回滚到 ${shortRevision(revision.revision)}`}
                    disabled={!canRollback || rollbackPending}
                    onClick={() => onRollback(revision)}
                  >
                    <RotateCcwIcon data-icon="inline-start" />
                    回滚
                  </Button>
                </div>
              )
            })}
          </div>
        )}
      </CardContent>
    </Card>
  )
}

export function ConfigPage() {
  const queryClient = useQueryClient()
  const settingsQuery = useSettingsQuery()
  const effectiveQuery = useEffectiveConfigQuery()
  const draftQuery = useConfigDraftQuery()
  const revisionsQuery = useConfigRevisionsQuery()

  const settings = settingsQuery.data
  const draft = draftQuery.data ?? null
  const revisions = sortRevisions(revisionsQuery.data?.revisions)
  // revisions 加载成功后 active 一定已知（契约里是 string，可能为空串）：
  // 空串也要原样交给 BFF，由 BFF 决定「无基线就省略」，不能当成“没加载到”。
  const activeRevision: string | null = revisionsQuery.data
    ? revisionsQuery.data.active
    : null

  const editGate = gateFor(settings, "edit_config")
  const applyGate = gateFor(settings, "apply_config")
  const restartGate = gateFor(settings, "restart_probe")
  const canEdit = editGate === null
  const canApply = applyGate === null
  const canRestart = restartGate === null
  const gatedCapabilities = [editGate, applyGate, restartGate].filter(
    (item): item is CapabilityItem => item !== null
  )

  // 用户编辑过的正文；null 表示跟随草稿/模板（derive 而不是 effect 同步）。
  const [editedContent, setEditedContent] = useState<string | null>(null)
  const [feedback, setFeedback] = useState<Feedback | null>(null)
  const [validation, setValidation] = useState<ValidationView | null>(null)
  const [applyOpen, setApplyOpen] = useState(false)
  const [applyRestart, setApplyRestart] = useState(false)
  const [applyUseExpected, setApplyUseExpected] = useState(true)
  const [restartOpen, setRestartOpen] = useState(false)
  const [rollbackOpen, setRollbackOpen] = useState(false)
  const [rollbackTarget, setRollbackTarget] = useState<ConfigRevision | null>(
    null
  )
  const [rollbackRestart, setRollbackRestart] = useState(false)

  const template = effectiveQuery.data
    ? JSON.stringify(effectiveQuery.data.config ?? {}, null, 2)
    : null
  // 只有 404 draft_not_found 被 useConfigDraftQuery 归一成 null；这里再出现的
  // 失败就是网络/5xx/非预期 404——草稿状态未知。
  const draftLoadError: unknown = draftQuery.isError ? draftQuery.error : null
  const draftUnavailable = draftLoadError !== null
  // 等草稿查询落定：有草稿用草稿，没有才退回有效配置模板（模板不是草稿）。
  // 草稿查询失败时不能回退：模板是脱敏后的 effective config，存回去等于用
  // "<redacted>" 覆盖真凭据。此时编辑器留空，保存/校验/应用全部禁用。
  const initialContent =
    draftQuery.isPending || draftUnavailable
      ? null
      : (draft?.content ?? template)
  const content = editedContent ?? initialContent

  const baseline = draft?.content ?? template
  const dirty = content !== null && baseline !== null && content !== baseline
  const byteSize = content === null ? 0 : draftByteSize(content)
  const tooLarge = byteSize > MAX_DRAFT_BYTES
  // 脱敏占位符：来自 GET /config 的有效配置（或在升级前存下的草稿）。
  // 保存/校验/应用都等于用 `<redacted>` 覆盖真实 token，BFF 也会 400；UI 先拦。
  const redactedToken = hasRedactedToken(content)
  // contract-v1.5.0 新配置段的风险提示（允许的组合，但后果要说清楚）。
  const riskHints = configRiskHints(content)
  const revisionsReady = revisionsQuery.isSuccess
  const canSaveDraft =
    canEdit &&
    !draftUnavailable &&
    !redactedToken &&
    content !== null &&
    byteSize > 0 &&
    !tooLarge
  const canValidate =
    canEdit &&
    !draftUnavailable &&
    !redactedToken &&
    content !== null &&
    byteSize > 0 &&
    !tooLarge
  // expected_revision 只能来自已成功加载的 revisions.active：没加载成功就
  // 不知道活动版本，此时 apply 必须禁用，而不是默默地不加乐观锁。
  const canApplyDraft =
    canApply &&
    !draftUnavailable &&
    !redactedToken &&
    revisionsReady &&
    draft !== null &&
    content !== null &&
    !dirty &&
    !tooLarge

  const applyBlockedReason = (() => {
    if (applyGate) {
      return applyGate.requires
    }
    if (redactedToken) {
      return "api.token 是脱敏占位符，请重新输入或删除该字段"
    }
    if (draftUnavailable) {
      return "草稿加载失败，重试成功后才能应用"
    }
    if (draft === null || dirty) {
      return "请先保存草稿"
    }
    if (revisionsQuery.isPending) {
      return "正在加载历史版本（active revision）…"
    }
    if (revisionsQuery.isError) {
      return "历史版本加载失败，重试后再应用"
    }
    if (tooLarge) {
      return "草稿超过 48 KiB"
    }
    return undefined
  })()

  const saveMutation = useMutation({
    mutationFn: (text: string) => saveConfigDraft(text),
    onSuccess: (payload) => {
      queryClient.setQueryData(configDraftQueryKey, payload)
      setEditedContent(payload.content)
      setValidation(null)
      setFeedback(null)
      toast.success("草稿已保存", {
        description: `revision ${shortRevision(payload.revision)} · ${formatBytes(payload.size)}`,
      })
    },
    onError: (error) => {
      setFeedback({
        tone: "error",
        title: "保存草稿失败",
        detail: configFailureDetail(error),
      })
    },
  })

  const validateMutation = useMutation({
    mutationFn: () => {
      if (content === null) {
        throw new Error("草稿为空")
      }
      // 保存过且内容未改动时用 revision，让 BFF 校验落库的那份文本。
      return draft && !dirty
        ? validateConfig({ revision: draft.revision })
        : validateConfig({ content })
    },
    onSuccess: (result) => {
      setFeedback(null)
      setValidation({ kind: "result", result })
      if (result.valid) {
        toast.success("配置校验通过", {
          description: `exit ${result.exit_code}`,
        })
      }
    },
    onError: (error) => {
      setValidation({
        kind: "error",
        title: isHelperUnavailable(error) ? "特权 helper 未就绪" : "校验未通过",
        detail: configFailureDetail(error),
      })
    },
  })

  const applyMutation = useMutation({
    mutationFn: (input: {
      restart: boolean
      expectedRevision: string | null
    }) => {
      if (!draft) {
        throw new Error("没有可应用的草稿，请先保存草稿")
      }
      return applyConfig({
        revision: draft.revision,
        expected_revision: input.expectedRevision ?? undefined,
        restart: input.restart,
      })
    },
    onSuccess: (result, input) => {
      setApplyOpen(false)
      setValidation(null)
      void queryClient.invalidateQueries({ queryKey: configQueryKey })
      if (input.restart && !result.restarted) {
        setFeedback({
          tone: "warning",
          title: "已应用，重启失败",
          detail: `配置已写入 ${result.path}（revision ${shortRevision(result.revision)}），但探针没有重启。`,
        })
        return
      }
      setFeedback(null)
      toast.success("配置已应用", {
        description: `revision ${shortRevision(result.revision)}${
          result.restarted ? " · 已重启探针" : ""
        }`,
      })
    },
    onError: (error) => {
      setApplyOpen(false)
      void queryClient.invalidateQueries({ queryKey: configQueryKey })
      if (appliedButRestartFailed(error)) {
        // 已落盘、只是 restart 失败：用警告而不是失败提示，避免用户重复应用。
        setFeedback({
          tone: "warning",
          title: "已应用，重启失败",
          detail: configFailureDetail(error),
        })
        return
      }
      if (isApplyBusy(error)) {
        // apply_busy 也是 409，但它不是版本冲突：helper 同一时间只接一个
        // apply/rollback，语义是“稍后重试”，不能叫用户去重新确认版本。
        setFeedback({
          tone: "error",
          title: "helper 忙，可重试",
          detail: `${configFailureDetail(error)}；另一个 apply/rollback 正在跑，稍后重试即可。`,
        })
        return
      }
      if (isRevisionConflict(error)) {
        setFeedback({
          tone: "error",
          title: "活动版本已变化，未应用",
          detail: `${configFailureDetail(error)}；历史版本已刷新，请重新确认后重试。`,
        })
        return
      }
      setFeedback({
        tone: "error",
        title: isHelperUnavailable(error)
          ? "特权 helper 未就绪"
          : "应用配置失败",
        detail: configFailureDetail(error),
      })
    },
  })

  const rollbackMutation = useMutation({
    mutationFn: (input: { revision: string; restart: boolean }) =>
      rollbackConfig(input.revision, input.restart),
    onSuccess: (result, input) => {
      setRollbackOpen(false)
      setValidation(null)
      void queryClient.invalidateQueries({ queryKey: configQueryKey })
      if (input.restart && !result.restarted) {
        // 请求了重启但 helper 没执行（HELPER_ALLOW_RESTART 关闭）：文件已回滚，
        // 探针仍在跑旧配置。不能笼统说“已回滚”让用户以为已生效。
        setFeedback({
          tone: "warning",
          title: "已回滚，但未重启",
          detail: `配置已回滚到 ${shortRevision(
            result.revision
          )}，但 helper 没有重启探针（HELPER_ALLOW_RESTART 关闭），正在跑的进程还是旧配置。在 /etc/probe-helper/env 设 HELPER_ALLOW_RESTART=1 并重启 probe-helper.service，或手动重启 probe.service。`,
        })
        return
      }
      setFeedback(null)
      toast.success(input.restart ? "已回滚且已重启" : "配置已回滚", {
        description: `revision ${shortRevision(result.revision)}${
          result.restarted ? " · 已重启探针" : ""
        }`,
      })
    },
    onError: (error) => {
      setRollbackOpen(false)
      void queryClient.invalidateQueries({ queryKey: configQueryKey })
      if (appliedButRestartFailed(error)) {
        // 回滚已落盘、只是 restart 失败（detail.applied=true）：警告而非失败。
        setFeedback({
          tone: "warning",
          title: "已回滚，重启失败",
          detail: configFailureDetail(error),
        })
        return
      }
      if (isApplyBusy(error)) {
        setFeedback({
          tone: "error",
          title: "helper 忙，可重试",
          detail: `${configFailureDetail(error)}；另一个 apply/rollback 正在跑，稍后重试即可。`,
        })
        return
      }
      setFeedback({
        tone: "error",
        title: isHelperUnavailable(error) ? "特权 helper 未就绪" : "回滚失败",
        detail: configFailureDetail(error),
      })
    },
  })

  const restartMutation = useMutation({
    mutationFn: restartProbe,
    onSuccess: (result) => {
      toast.success("探针已重启", {
        description: `${result.unit} · exit ${result.exit_code}`,
      })
      if (result.stderr_tail) {
        setFeedback({
          tone: "warning",
          title: "重启命令返回了 stderr",
          detail: result.stderr_tail,
        })
      } else {
        setFeedback(null)
      }
    },
    onError: (error) => {
      if (isHelperUnsupported(error)) {
        setFeedback({
          tone: "error",
          title: "helper 未开启重启动作",
          detail:
            "probe-helper 默认关闭 system.restart_probe。在 /etc/probe-helper/env 设 HELPER_ALLOW_RESTART=1，然后重启 probe-helper.service 再回来重试。",
        })
        return
      }
      setFeedback({
        tone: "error",
        title: isHelperUnavailable(error)
          ? "特权 helper 未就绪"
          : "重启探针失败",
        detail: configFailureDetail(error),
      })
    },
  })

  if (settingsQuery.isPending) {
    return (
      <div className="flex flex-col gap-4">
        <Skeleton className="h-8 w-32" />
        <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_22rem]">
          <Skeleton className="h-[520px] w-full" />
          <div className="flex flex-col gap-4">
            <Skeleton className="h-40 w-full" />
            <Skeleton className="h-56 w-full" />
          </div>
        </div>
      </div>
    )
  }

  if (settingsQuery.isError) {
    return (
      <Empty className="border">
        <EmptyHeader>
          <EmptyTitle>配置页加载失败</EmptyTitle>
          <EmptyDescription>
            {errorMessage(settingsQuery.error)}
          </EmptyDescription>
        </EmptyHeader>
      </Empty>
    )
  }

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight">配置</h1>
          <p className="text-sm text-muted-foreground">
            草稿 → 校验 → 应用 / 回滚；写操作经 root helper，BFF 不直接改
            /xbits/etc。
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button
            variant="outline"
            size="sm"
            disabled={!canSaveDraft || saveMutation.isPending}
            title={editGate?.requires}
            onClick={() => {
              if (content !== null) {
                saveMutation.mutate(content)
              }
            }}
          >
            {saveMutation.isPending ? (
              <Spinner data-icon="inline-start" />
            ) : (
              <SaveIcon data-icon="inline-start" />
            )}
            保存草稿
          </Button>
          <Button
            variant="outline"
            size="sm"
            disabled={!canValidate || validateMutation.isPending}
            title={editGate?.requires}
            onClick={() => validateMutation.mutate()}
          >
            {validateMutation.isPending ? (
              <Spinner data-icon="inline-start" />
            ) : (
              <ShieldCheckIcon data-icon="inline-start" />
            )}
            校验
          </Button>
          <Button
            size="sm"
            disabled={!canApplyDraft || applyMutation.isPending}
            title={applyBlockedReason}
            onClick={() => {
              setApplyRestart(false)
              setApplyUseExpected(true)
              setApplyOpen(true)
            }}
          >
            {applyMutation.isPending ? (
              <Spinner data-icon="inline-start" />
            ) : (
              <FileCogIcon data-icon="inline-start" />
            )}
            应用
          </Button>
          <Button
            variant="destructive"
            size="sm"
            disabled={!canRestart || restartMutation.isPending}
            title={restartGate?.requires}
            onClick={() => setRestartOpen(true)}
          >
            {restartMutation.isPending ? (
              <Spinner data-icon="inline-start" />
            ) : (
              <ZapIcon data-icon="inline-start" />
            )}
            重启探针
          </Button>
        </div>
      </div>

      {gatedCapabilities.length > 0 ? (
        <Alert>
          <ShieldAlertIcon />
          <AlertTitle>部分配置能力未开放</AlertTitle>
          <AlertDescription>
            <ul className="flex flex-col gap-1">
              {gatedCapabilities.map((item) => (
                <li key={item.id}>
                  {item.label}：依赖 {item.requires}
                </li>
              ))}
            </ul>
          </AlertDescription>
        </Alert>
      ) : null}

      {feedback ? (
        <Alert variant={feedback.tone === "error" ? "destructive" : "default"}>
          {feedback.tone === "error" ? (
            <CircleAlertIcon />
          ) : (
            <TriangleAlertIcon />
          )}
          <AlertTitle>{feedback.title}</AlertTitle>
          <AlertDescription className="flex flex-col gap-2">
            <DetailBlock text={feedback.detail} />
          </AlertDescription>
        </Alert>
      ) : null}

      <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_22rem]">
        <Card className="min-w-0">
          <CardHeader>
            <CardTitle>探针配置</CardTitle>
            <CardDescription>
              编辑器预填最新草稿；没有草稿时使用 GET /config
              的有效配置模板。应用只接受已保存的草稿。
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-4">
            {draftUnavailable ? (
              <Alert variant="destructive">
                <CircleAlertIcon />
                <AlertTitle>草稿加载失败，已暂停保存/校验/应用</AlertTitle>
                <AlertDescription className="flex flex-col gap-2">
                  <span>{configFailureDetail(draftLoadError)}</span>
                  <span>
                    重试成功前不会用有效配置（凭据已脱敏）顶替草稿，避免把占位符写进正本。
                  </span>
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={() => void draftQuery.refetch()}
                  >
                    重试
                  </Button>
                </AlertDescription>
              </Alert>
            ) : null}
            {effectiveQuery.isError && draft === null ? (
              <Alert variant="destructive">
                <CircleAlertIcon />
                <AlertTitle>有效配置加载失败</AlertTitle>
                <AlertDescription>
                  {configFailureDetail(effectiveQuery.error)}
                </AlertDescription>
              </Alert>
            ) : null}
            {redactedToken ? (
              <Alert variant="destructive">
                <ShieldAlertIcon />
                <AlertTitle>api.token 是脱敏占位符 &lt;redacted&gt;</AlertTitle>
                <AlertDescription className="flex flex-col gap-1">
                  <span>
                    这份正文来自 probe
                    脱敏后的有效配置。原样保存、校验或应用会用占位符覆盖真实
                    token（BFF 会返回 400 invalid_draft）。
                  </span>
                  <span>
                    请重新输入真实 token，或删除{" "}
                    <code className="font-mono">api.token</code>{" "}
                    字段后再继续；在此之前保存/校验/应用已禁用。
                  </span>
                </AlertDescription>
              </Alert>
            ) : null}
            <FieldGroup>
              <Field
                data-invalid={tooLarge || redactedToken ? true : undefined}
              >
                <FieldLabel htmlFor="config-editor">配置草稿 JSON</FieldLabel>
                <Textarea
                  id="config-editor"
                  value={content ?? ""}
                  onChange={(event) => {
                    setEditedContent(event.target.value)
                    setValidation(null)
                  }}
                  readOnly={!canEdit || draftUnavailable}
                  aria-invalid={tooLarge || redactedToken ? true : undefined}
                  spellCheck={false}
                  rows={18}
                  className="max-h-[70vh] min-h-[420px] resize-y font-mono text-xs leading-relaxed"
                  placeholder='{"capture": {"interface": "eth1"}}'
                />
                {tooLarge ? (
                  <FieldError>
                    草稿超过 48 KiB（{formatNumber(MAX_DRAFT_BYTES)}{" "}
                    字节），保存按钮已禁用。
                  </FieldError>
                ) : (
                  <FieldDescription>
                    {formatNumber(byteSize)} / {formatNumber(MAX_DRAFT_BYTES)}{" "}
                    字节（48 KiB）
                    {draftUnavailable
                      ? " · 草稿状态未知（加载失败）"
                      : dirty
                        ? " · 有未保存改动"
                        : draft
                          ? " · 已保存为草稿"
                          : " · 来自有效配置模板，尚未成为草稿"}
                  </FieldDescription>
                )}
              </Field>
            </FieldGroup>
            <Separator />
            <div className="flex flex-col gap-2 text-xs text-muted-foreground">
              <p className="text-sm font-medium text-foreground">
                contract-v1.5.0 配置段
              </p>
              <ul className="flex list-disc flex-col gap-1 pl-4">
                <li>
                  <code className="font-mono">
                    connector_state.control_business
                  </code>
                  （默认 true）：false 表示只观测/展示 connector 状态，Kafka C
                  时不会停 capture/spool；{" "}
                  <code className="font-mono">state_file</code> 默认
                  /run/probe/egress/connector-state.json，enabled=true
                  时不能为空。
                </li>
                <li>
                  <code className="font-mono">suricata.enabled</code>（默认
                  false）：只表示部署里有以{" "}
                  <code className="font-mono">spool.handoff</code> 为输入的
                  sidecar；启用前需要{" "}
                  <code className="font-mono">spool.handoff_enabled=true</code>
                  ，否则健康报 misconfigured（配置允许，但不喂数据）。
                </li>
              </ul>
            </div>
            {riskHints.map((hint) => (
              <Alert key={hint.title}>
                <TriangleAlertIcon />
                <AlertTitle>{hint.title}</AlertTitle>
                <AlertDescription>{hint.detail}</AlertDescription>
              </Alert>
            ))}
            {canApplyDraft ? null : (
              <p className="text-xs text-muted-foreground">
                {redactedToken
                  ? "api.token 是脱敏占位符；重新输入或删除该字段前不能应用。"
                  : draftUnavailable
                    ? "草稿加载失败；重试成功前不能应用。"
                    : draft === null
                      ? "应用前请先保存草稿。"
                      : dirty
                        ? "编辑器有未保存改动；应用只会使用已保存的草稿。"
                        : revisionsReady
                          ? "当前能力或草稿状态不允许应用。"
                          : "历史版本未就绪；确认不了 active revision 前不应用。"}
              </p>
            )}
          </CardContent>
        </Card>

        <div className="flex flex-col gap-4">
          <DraftCard
            draft={draft}
            templateAvailable={template !== null}
            dirty={dirty}
            loadFailed={draftUnavailable}
          />
          <ValidationCard view={validation} />
          <RevisionsCard
            revisions={revisions}
            active={activeRevision}
            isPending={revisionsQuery.isPending}
            error={revisionsQuery.isError ? revisionsQuery.error : null}
            canRollback={canApply}
            rollbackPending={rollbackMutation.isPending}
            onRollback={(revision) => {
              setRollbackRestart(false)
              setRollbackTarget(revision)
              setRollbackOpen(true)
            }}
            onRetry={() => void revisionsQuery.refetch()}
          />
        </div>
      </div>

      <AlertDialog open={applyOpen} onOpenChange={setApplyOpen}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>应用草稿？</AlertDialogTitle>
            <AlertDialogDescription>
              草稿 {shortRevision(draft?.revision)} 会写入探针配置路径，helper
              先备份当前文件
              {activeRevision
                ? `（活动版本 ${shortRevision(activeRevision)}）`
                : ""}
              。
            </AlertDialogDescription>
          </AlertDialogHeader>
          <FieldGroup>
            <Field orientation="horizontal">
              <Checkbox
                id="apply-expected"
                checked={applyUseExpected}
                onCheckedChange={(checked) =>
                  setApplyUseExpected(checked === true)
                }
              />
              <FieldLabel htmlFor="apply-expected">
                校验活动版本（expected_revision）
              </FieldLabel>
            </Field>
            <Field orientation="horizontal">
              <Checkbox
                id="apply-restart"
                checked={applyRestart}
                onCheckedChange={(checked) => setApplyRestart(checked === true)}
              />
              <FieldLabel htmlFor="apply-restart">应用后重启探针</FieldLabel>
            </Field>
          </FieldGroup>
          <AlertDialogFooter>
            <AlertDialogCancel>取消</AlertDialogCancel>
            <AlertDialogAction
              disabled={applyMutation.isPending}
              onClick={() =>
                applyMutation.mutate({
                  restart: applyRestart,
                  expectedRevision: applyUseExpected ? activeRevision : null,
                })
              }
            >
              {applyMutation.isPending ? (
                <Spinner data-icon="inline-start" />
              ) : null}
              应用配置
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      <AlertDialog open={restartOpen} onOpenChange={setRestartOpen}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>重启探针服务？</AlertDialogTitle>
            <AlertDialogDescription>
              helper 会执行 systemctl restart
              probe.service；抓包会短暂中断，规则与配置保持不变。
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>取消</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              disabled={restartMutation.isPending}
              onClick={() => restartMutation.mutate()}
            >
              {restartMutation.isPending ? (
                <Spinner data-icon="inline-start" />
              ) : null}
              确认重启
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      <AlertDialog
        open={rollbackOpen}
        onOpenChange={(open) => {
          setRollbackOpen(open)
          if (!open) {
            setRollbackRestart(false)
          }
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              回滚到 {shortRevision(rollbackTarget?.revision)}？
            </AlertDialogTitle>
            <AlertDialogDescription>
              该历史版本会重新写回探针配置，当前文件先备份；草稿不受影响。
            </AlertDialogDescription>
          </AlertDialogHeader>
          <FieldGroup>
            <Field orientation="horizontal">
              <Checkbox
                id="rollback-restart"
                checked={rollbackRestart}
                onCheckedChange={(checked) =>
                  setRollbackRestart(checked === true)
                }
              />
              <FieldLabel htmlFor="rollback-restart">回滚后重启探针</FieldLabel>
            </Field>
          </FieldGroup>
          <AlertDialogFooter>
            <AlertDialogCancel>取消</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              disabled={rollbackMutation.isPending}
              onClick={() => {
                if (rollbackTarget) {
                  rollbackMutation.mutate({
                    revision: rollbackTarget.revision,
                    restart: rollbackRestart,
                  })
                }
              }}
            >
              {rollbackMutation.isPending ? (
                <Spinner data-icon="inline-start" />
              ) : null}
              回滚
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  )
}
