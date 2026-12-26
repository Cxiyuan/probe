import { useState } from "react"
import { useQueryClient } from "@tanstack/react-query"
import { RefreshCwIcon, ScrollTextIcon, SearchIcon } from "lucide-react"

import { ApiError, errorMessage } from "@/api/client"
import { useLogsQuery, type LogQuery } from "@/api/logs"
import type { LogEntry } from "@/api/types"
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
  Empty,
  EmptyContent,
  EmptyDescription,
  EmptyHeader,
  EmptyTitle,
} from "@/components/ui/empty"
import { Field, FieldLabel } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import {
  Select,
  SelectContent,
  SelectGroup,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select"
import { Skeleton } from "@/components/ui/skeleton"
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table"

const LEVEL_ITEMS = [
  { label: "全部级别", value: "all" },
  { label: "emerg", value: "emerg" },
  { label: "alert", value: "alert" },
  { label: "crit", value: "crit" },
  { label: "err", value: "err" },
  { label: "warning", value: "warning" },
  { label: "notice", value: "notice" },
  { label: "info", value: "info" },
  { label: "debug", value: "debug" },
]

const SINCE_ITEMS = [
  { label: "全部时间", value: "all" },
  { label: "最近 15 分钟", value: "15m" },
  { label: "最近 1 小时", value: "1h" },
  { label: "最近 6 小时", value: "6h" },
  { label: "最近 1 天", value: "1d" },
  { label: "今天", value: "today" },
]

const LIMIT_ITEMS = ["50", "100", "200", "500"].map((value) => ({
  label: `${value} 条`,
  value,
}))

const DEFAULT_QUERY: LogQuery = {
  limit: 100,
  level: "all",
  since: "all",
  q: "",
}

function levelVariant(
  level: string
): "default" | "secondary" | "destructive" | "outline" {
  if (["emerg", "alert", "crit", "err"].includes(level)) {
    return "destructive"
  }
  if (level === "warning") {
    return "secondary"
  }
  if (level === "debug") {
    return "outline"
  }
  return "default"
}

function LogRow({ entry }: { entry: LogEntry }) {
  return (
    <TableRow>
      <TableCell className="font-mono text-xs whitespace-nowrap text-muted-foreground">
        {entry.ts.replace("T", " ").replace("+00:00", "Z")}
      </TableCell>
      <TableCell>
        <Badge variant={levelVariant(entry.level)}>{entry.level}</Badge>
      </TableCell>
      <TableCell className="font-mono text-xs whitespace-nowrap">
        {entry.unit}
      </TableCell>
      <TableCell className="max-w-[52ch] font-mono text-xs break-words whitespace-pre-wrap">
        {entry.message}
      </TableCell>
    </TableRow>
  )
}

export function LogsPage() {
  const queryClient = useQueryClient()
  const [draft, setDraft] = useState<LogQuery>(DEFAULT_QUERY)
  const [query, setQuery] = useState<LogQuery>(DEFAULT_QUERY)
  const logsQuery = useLogsQuery(query)
  const entries = logsQuery.data?.entries ?? []
  const unavailable =
    logsQuery.error instanceof ApiError &&
    logsQuery.error.code === "logs_unavailable"

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight">日志</h1>
          <p className="text-sm text-muted-foreground">
            只读 journald；关键字为纯子串匹配（大小写不敏感），不支持正则。
          </p>
        </div>
        <Button
          variant="outline"
          size="sm"
          onClick={() =>
            void queryClient.invalidateQueries({ queryKey: ["logs"] })
          }
        >
          <RefreshCwIcon data-icon="inline-start" />
          刷新
        </Button>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>查询</CardTitle>
          <CardDescription>
            先按条件抓取，再做级别与关键字过滤；limit 是抓取上限（默认最大
            500）。
          </CardDescription>
        </CardHeader>
        <CardContent>
          <form
            onSubmit={(event) => {
              event.preventDefault()
              setQuery(draft)
            }}
          >
            <div className="flex flex-col gap-3 sm:flex-row sm:flex-wrap sm:items-end">
              <Field className="w-40">
                <FieldLabel>级别</FieldLabel>
                <Select
                  items={LEVEL_ITEMS}
                  value={draft.level}
                  onValueChange={(value) =>
                    setDraft({ ...draft, level: String(value) })
                  }
                >
                  <SelectTrigger className="w-full">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectGroup>
                      {LEVEL_ITEMS.map((item) => (
                        <SelectItem key={item.value} value={item.value}>
                          {item.label}
                        </SelectItem>
                      ))}
                    </SelectGroup>
                  </SelectContent>
                </Select>
              </Field>
              <Field className="w-40">
                <FieldLabel>时间窗</FieldLabel>
                <Select
                  items={SINCE_ITEMS}
                  value={draft.since}
                  onValueChange={(value) =>
                    setDraft({ ...draft, since: String(value) })
                  }
                >
                  <SelectTrigger className="w-full">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectGroup>
                      {SINCE_ITEMS.map((item) => (
                        <SelectItem key={item.value} value={item.value}>
                          {item.label}
                        </SelectItem>
                      ))}
                    </SelectGroup>
                  </SelectContent>
                </Select>
              </Field>
              <Field className="w-56">
                <FieldLabel htmlFor="log-q">关键字</FieldLabel>
                <Input
                  id="log-q"
                  value={draft.q}
                  onChange={(event) =>
                    setDraft({ ...draft, q: event.target.value })
                  }
                  placeholder="例如 zeek 或 error"
                  maxLength={128}
                  spellCheck={false}
                />
              </Field>
              <Field className="w-28">
                <FieldLabel>条数</FieldLabel>
                <Select
                  items={LIMIT_ITEMS}
                  value={String(draft.limit)}
                  onValueChange={(value) =>
                    setDraft({ ...draft, limit: Number(value) })
                  }
                >
                  <SelectTrigger className="w-full">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectGroup>
                      {LIMIT_ITEMS.map((item) => (
                        <SelectItem key={item.value} value={item.value}>
                          {item.label}
                        </SelectItem>
                      ))}
                    </SelectGroup>
                  </SelectContent>
                </Select>
              </Field>
              <Button type="submit" variant="secondary">
                <SearchIcon data-icon="inline-start" />
                查询
              </Button>
              <Button
                type="button"
                variant="ghost"
                onClick={() => {
                  setDraft(DEFAULT_QUERY)
                  setQuery(DEFAULT_QUERY)
                }}
              >
                重置
              </Button>
            </div>
          </form>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>日志条目</CardTitle>
          <CardDescription>
            {logsQuery.data
              ? `${logsQuery.data.count} 条 · 来源 ${logsQuery.data.source}
                ${logsQuery.data.q ? ` · 过滤 “${logsQuery.data.q}”` : ""}`
              : "按条件查询 journald"}
          </CardDescription>
        </CardHeader>
        <CardContent>
          {logsQuery.isPending ? (
            <div className="flex flex-col gap-2">
              {Array.from({ length: 8 }).map((_, index) => (
                <Skeleton key={index} className="h-9 w-full" />
              ))}
            </div>
          ) : unavailable ? (
            // journald 不可用是独立状态：不能再落到“没有匹配的日志”空态。
            <Alert variant="destructive">
              <ScrollTextIcon />
              <AlertTitle>journald 不可用</AlertTitle>
              <AlertDescription>
                {errorMessage(logsQuery.error)}。确认 probe-ui 已加入
                systemd-journal 组，且宿主使用 systemd。
              </AlertDescription>
            </Alert>
          ) : logsQuery.isError ? (
            <Empty className="border-0">
              <EmptyHeader>
                <EmptyTitle>日志加载失败</EmptyTitle>
                <EmptyDescription>
                  {errorMessage(logsQuery.error)}
                </EmptyDescription>
              </EmptyHeader>
              <EmptyContent>
                <Button
                  variant="outline"
                  onClick={() => void logsQuery.refetch()}
                >
                  重试
                </Button>
              </EmptyContent>
            </Empty>
          ) : entries.length === 0 ? (
            <Empty className="border-0">
              <EmptyHeader>
                <EmptyTitle>没有匹配的日志</EmptyTitle>
                <EmptyDescription>
                  放宽时间窗或去掉关键字后重试；统计仍可在概览页查看。
                </EmptyDescription>
              </EmptyHeader>
            </Empty>
          ) : (
            <div className="overflow-x-auto">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead className="w-48">时间</TableHead>
                    <TableHead className="w-24">级别</TableHead>
                    <TableHead className="w-40">unit</TableHead>
                    <TableHead>消息</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {entries.map((entry, index) => (
                    <LogRow key={`${entry.ts}-${index}`} entry={entry} />
                  ))}
                </TableBody>
              </Table>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  )
}
