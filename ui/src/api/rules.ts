import { useQuery } from "@tanstack/react-query"

import { apiFetch } from "./client"
import type {
  ExportDocument,
  ImportResult,
  Rule,
  RuleFilters,
  RuleInput,
  RulesDeleteInput,
  RulesImportInput,
  RulesResponse,
} from "./types"

export type { RuleInput }

export function rulesQueryKey(filters: RuleFilters) {
  return ["rules", filters] as const
}

export function useRulesQuery(filters: RuleFilters) {
  return useQuery({
    queryKey: rulesQueryKey(filters),
    queryFn: () => {
      const params = new URLSearchParams()
      for (const [key, value] of Object.entries(filters)) {
        if (value.trim() && value !== "any") {
          params.set(key, value.trim())
        }
      }
      const query = params.toString()
      return apiFetch<RulesResponse>(query ? `/rules?${query}` : "/rules")
    },
    retry: 1,
  })
}

export function createRule(body: RuleInput): Promise<{ rule: Rule }> {
  return apiFetch<{ rule: Rule }>("/rules", { method: "POST", body })
}

export function updateRule(
  id: number,
  body: RuleInput
): Promise<{ rule: Rule }> {
  return apiFetch<{ rule: Rule }>(`/rules/${id}`, { method: "PUT", body })
}

export function deleteRule(id: number): Promise<{ deleted: number }> {
  return apiFetch<{ deleted: number }>(`/rules/${id}`, { method: "DELETE" })
}

export function deleteRules(ids: number[]): Promise<{ deleted: number }> {
  const body: RulesDeleteInput = { ids }
  return apiFetch<{ deleted: number }>("/rules/delete", {
    method: "POST",
    body,
  })
}

export function exportRules(): Promise<ExportDocument> {
  return apiFetch<ExportDocument>("/rules/export")
}

export function importRules(
  rules: unknown[],
  dryRun: boolean
): Promise<ImportResult> {
  const body: RulesImportInput = { rules, dry_run: dryRun }
  return apiFetch<ImportResult>("/rules/import", {
    method: "POST",
    body,
  })
}
