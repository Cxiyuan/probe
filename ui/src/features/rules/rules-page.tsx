import { ListFilterIcon } from "lucide-react"

import { ComingSoonPage } from "@/features/coming-soon-page"

export function RulesPage() {
  return (
    <ComingSoonPage
      title="规则管理"
      description="列表、创建/编辑、批量删除与导入导出将在下一个提交接入 BFF 的 /rules 契约。"
      icon={ListFilterIcon}
    />
  )
}
