import { useQuery } from "@tanstack/react-query"

import { apiFetch, setCsrfToken } from "./client"
import type {
  BootstrapInput,
  BootstrapResponse,
  LoginInput,
  LoginResponse,
  LogoutResponse,
  SessionResponse,
} from "./types"

export const sessionQueryKey = ["session"] as const

export function fetchSession(): Promise<SessionResponse> {
  return apiFetch<SessionResponse>("/auth/session")
}

export function useSessionQuery() {
  return useQuery({
    queryKey: sessionQueryKey,
    queryFn: fetchSession,
    retry: false,
    staleTime: 30_000,
  })
}

export function applySession(session: SessionResponse): SessionResponse {
  // 契约里 `csrf_token` 可空（匿名态），运行时统一归一成 null。
  setCsrfToken(session.csrf_token ?? null)
  return session
}

export async function login(password: string): Promise<LoginResponse> {
  const body: LoginInput = { password }
  return applySession(
    await apiFetch<LoginResponse>("/auth/login", {
      method: "POST",
      body,
    })
  )
}

export async function bootstrap(
  token: string,
  password: string
): Promise<BootstrapResponse> {
  const body: BootstrapInput = { token, password }
  return applySession(
    await apiFetch<BootstrapResponse>("/auth/bootstrap", {
      method: "POST",
      body,
    })
  )
}

export async function logout(): Promise<void> {
  await apiFetch<LogoutResponse>("/auth/logout", { method: "POST" })
  setCsrfToken(null)
}
