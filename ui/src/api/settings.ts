import { useQuery } from "@tanstack/react-query"

import { apiFetch } from "./client"
import type { PasswordChangeResponse, SettingsResponse } from "./types"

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
  return apiFetch<PasswordChangeResponse>("/settings/password", {
    method: "POST",
    body: {
      current_password: currentPassword,
      new_password: newPassword,
    },
  })
}
