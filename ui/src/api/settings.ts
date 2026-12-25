import { useQuery } from "@tanstack/react-query"

import { apiFetch } from "./client"
import type {
  PasswordChangeInput,
  PasswordChangeResponse,
  SettingsResponse,
} from "./types"

export function useSettingsQuery() {
  return useQuery({
    queryKey: ["settings"],
    queryFn: () => apiFetch<SettingsResponse>("/settings"),
    retry: 1,
  })
}

export function changePassword(
  currentPassword: string,
  newPassword: string
): Promise<PasswordChangeResponse> {
  const body: PasswordChangeInput = {
    current_password: currentPassword,
    new_password: newPassword,
  }
  return apiFetch<PasswordChangeResponse>("/settings/password", {
    method: "POST",
    body,
  })
}
