// SPDX-License-Identifier: AGPL-3.0-or-later

import { api, ApiError } from './api.ts'
import { checkFilters, trailFilters, type TrailQuery } from './audit-trail.ts'

interface ExportPage {
  snapshot: string
  expires: string
  pruned_before?: string
  events: { id: string }[]
  next?: string
}

function nanoseconds(time: string): bigint {
  const fraction = time.match(/\.(\d+)/)?.[1] ?? ''
  return BigInt(Date.parse(time)) * 1_000_000n + BigInt(fraction.padEnd(9, '0').slice(3))
}

export async function auditSnapshot(q: TrailQuery, signal: AbortSignal, progress: (count: number) => void) {
  const problem = checkFilters(q)
  if (problem) throw new Error(problem)
  if (!q.since || !q.until) throw new Error('Set both Since and Until to download a snapshot.')
  const span = nanoseconds(q.until) - nanoseconds(q.since)
  if (span <= 0n || span > 31n * 86_400_000_000_000n) {
    throw new Error('Until must be after Since and no more than 31 days later.')
  }

  const params = trailFilters(q)
  params.set('limit', '1000')
  const cursors = new Set<string>()
  const parts: Blob[] = []
  const end = ']}'
  let snapshot = ''
  let count = 0
  let bytes = end.length
  for (;;) {
    signal.throwIfAborted()
    const page = await api<ExportPage>('/audit/export?' + params, 'POST', undefined, signal)
    signal.throwIfAborted()
    const { events, next, expires, pruned_before } = page
    if (!page.snapshot || !Array.isArray(events) || (snapshot && snapshot !== page.snapshot)) {
      throw new Error('The server returned an inconsistent snapshot.')
    }
    if (!snapshot) {
      snapshot = page.snapshot
      const header = JSON.stringify({ snapshot, expires, pruned_before })
      const start = new Blob([header.slice(0, -1), ',"events":['])
      bytes += start.size
      parts.push(start)
    }
    if (events.length) {
      const chunk = new Blob([count ? ',' : '', JSON.stringify(events).slice(1, -1)])
      bytes += chunk.size
      parts.push(chunk)
      count += events.length
    }
    if (bytes > 32 * 1024 * 1024) throw new Error('Snapshot exceeds 32 MiB. Narrow the filters and try again.')
    if (next === undefined) {
      return { snapshot, count, file: new Blob([...parts, end], { type: 'application/json' }) }
    }
    if (typeof next !== 'string' || !next || !events.length || cursors.has(next)) throw new Error('The snapshot cursor did not advance.')
    cursors.add(next)
    params.set('cursor', next)
    progress(count)
  }
}

export function exportFailure(err: unknown): string {
  if (err instanceof ApiError && err.status === 410) return 'This snapshot expired. Start a new download.'
  return err instanceof Error ? err.message : 'Try again.'
}
