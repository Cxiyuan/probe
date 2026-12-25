import { useQuery } from "@tanstack/react-query"

import { apiFetch, setCsrfToken } from "./client"
import type { BootstrapInput, LoginInput, SessionResponse } from "./types"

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
  setCsrfToken(session.csrf_token)
  return session
}

export async function login(password: string): Promise<SessionResponse> {
  const body: LoginInput = { password }
  return applySession(
    await apiFetch<SessionResponse>("/auth/login", {
      method: "POST",
      body,
    })
  )
}

export async function bootstrap(
  token: string,
  password: string
): Promise<SessionResponse> {
  const body: BootstrapInput = { token, password }
  return applySession(
    await apiFetch<SessionResponse>("/auth/bootstrap", {
      method: "POST",
      body,
    })
  )
}

export async function logout(): Promise<void> {
  await apiFetch<{ authenticated: boolean }>("/auth/logout", { method: "POST" })
  setCsrfToken(null)
}
