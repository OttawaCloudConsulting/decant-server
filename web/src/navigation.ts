// SPDX-License-Identifier: AGPL-3.0-or-later

import type { Account } from "./api.ts"

const routes = [
  ["/", "Home", "read_dashboards"],
  ["/requests", "Request lookup", "explain_own"],
  ["/exceptions/mine", "My exceptions", "request_exception"],
  ["/pulled", "Pulled packages", "explain_own"],
  ["/check", "Check a file", "explain_own"],
  ["/tokens", "Personal tokens", "own_tokens"],
  ["/exceptions", "Exception queue", "decide_exception"],
  ["/audit", "Audit trail", "explain_own"],
  ["/dashboards", "Dashboards", "read_dashboards"],
  ["/rules", "Rules", "read_policy"],
  ["/users", "Local users", "read_users"],
  ["/settings", "Settings", "read_policy"],
] as const

export function navigation(account: Account) {
  return routes.filter(([, , permission]) => account.permissions.includes(permission))
}

export function openDesktopSettings(account: Account | undefined, pathname: string, navigate: (path: string) => void) {
  if (!account?.desktop || pathname === "/settings") return
  if (navigation(account).some(([href]) => href === "/settings")) navigate("/settings")
}

export function requestPath(id: string): string {
  const path = requestLink(id)
  if (!path) throw new Error("Enter the request ID from the package client.")
  return path
}

export function requestLink(id: string): string | undefined {
  const value = id.trim()
  if (!value || value === "." || value === ".." || /[/?#\\]/.test(value)) {
    return undefined
  }
  return "/requests/" + encodeURIComponent(value)
}
