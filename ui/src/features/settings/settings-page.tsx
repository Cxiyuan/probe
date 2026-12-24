import { SettingsIcon } from "lucide-react"

import { ComingSoonPage } from "@/features/coming-soon-page"

export function SettingsPage() {
  return (
    <ComingSoonPage
      title="设置"
      description="只读运行参数、能力矩阵与改口令将在下一个提交接入 /settings 契约。"
      icon={SettingsIcon}
    />
  )
}
