// SPDX-License-Identifier: AGPL-3.0-or-later

const units: Record<string, number> = { h: 3600, m: 60, s: 1, ms: 1e-3, us: 1e-6, 'µs': 1e-6, 'μs': 1e-6, ns: 1e-9 }
const part = /(\d+(?:\.\d+)?)(h|ms|m|s|us|µs|μs|ns)/g

export function goDurationSeconds(value: string): number | null {
  if (!new RegExp(`^(?:${part.source})+$`).test(value)) return null
  let total = 0
  for (const [, n, unit] of value.matchAll(part)) total += Number(n) * (units[unit ?? ''] ?? 0)
  return total
}
