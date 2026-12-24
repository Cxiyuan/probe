import { ScrollTextIcon } from "lucide-react"

import { ComingSoonPage } from "@/features/coming-soon-page"

export function LogsPage() {
  return (
    <ComingSoonPage
      title="运行日志"
      description="journald 日志的级别/时间窗查询与关键字过滤将在下一个提交接入 /logs 契约。"
      icon={ScrollTextIcon}
    />
  )
}
