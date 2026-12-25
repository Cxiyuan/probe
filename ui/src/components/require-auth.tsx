import { useEffect, type ReactNode } from "react"
import { Navigate, useLocation } from "react-router"

import { useSessionQuery } from "@/api/session"
import { setCsrfToken } from "@/api/client"
import { errorMessage } from "@/api/client"
import { Button } from "@/components/ui/button"
import {
  Empty,
  EmptyContent,
  EmptyDescription,
  EmptyHeader,
  EmptyMedia,
  EmptyTitle,
} from "@/components/ui/empty"
import { Spinner } from "@/components/ui/spinner"
import { WifiOffIcon } from "lucide-react"

export function FullPageSpinner({ label = "正在加载…" }: { label?: string }) {
  return (
    <div className="flex min-h-svh flex-col items-center justify-center gap-3 text-muted-foreground">
      <Spinner className="size-6" />
      <p className="text-sm">{label}</p>
    </div>
  )
}

export function RequireAuth({ children }: { children: ReactNode }) {
  const location = useLocation()
  const session = useSessionQuery()

  useEffect(() => {
    if (session.data) {
      setCsrfToken(session.data.csrf_token ?? null)
    }
  }, [session.data])

  if (session.isPending) {
    return <FullPageSpinner label="正在校验会话…" />
  }

  if (session.isError) {
    return (
      <div className="flex min-h-svh items-center justify-center p-6">
        <Empty className="max-w-md border">
          <EmptyHeader>
            <EmptyMedia variant="icon">
              <WifiOffIcon />
            </EmptyMedia>
            <EmptyTitle>管理后台不可达</EmptyTitle>
            <EmptyDescription>
              {errorMessage(session.error)}。确认 probe-ui
              服务已启动，且当前页面通过 127.0.0.1 访问。
            </EmptyDescription>
          </EmptyHeader>
          <EmptyContent>
            <Button variant="outline" onClick={() => void session.refetch()}>
              重试
            </Button>
          </EmptyContent>
        </Empty>
      </div>
    )
  }

  if (!session.data?.authenticated) {
    return (
      <Navigate
        to="/login"
        replace
        state={{ from: location.pathname + location.search }}
      />
    )
  }

  return <>{children}</>
}
