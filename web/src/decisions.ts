// SPDX-License-Identifier: AGPL-3.0-or-later

import { h, type El } from './tree.ts'

export const ecosystemNames: Readonly<Record<string, string>> = {
  npm: 'npm', pypi: 'PyPI', maven: 'Maven', nuget: 'NuGet', go: 'Go', rubygems: 'RubyGems', cargo: 'Cargo', composer: 'Composer', oci: 'Docker (OCI)', helm: 'Helm',
}

export interface PackageRef { ecosystem: string; name: string }
export interface Repositories { repositories: { id: string; ecosystem: string; helm_mode?: 'index' }[]; gateway_url: string }
export interface Facts {
  effect?: number; basis?: number; reason?: string; rule?: string; enforced?: boolean
  top_severity?: number; policy_gen?: number; findings_gen?: number; finding_ids?: string[]
}
export interface AuditEvent {
  id: string; at: string; kind: string; request_id?: string; actor?: string
  consumer?: { id: string; kind?: number; credential?: string }
  repository?: string; package?: PackageRef; version?: string; decision?: Facts
  detail?: {
    groups?: { facts: Facts; versions: string[] }[]; withheld?: number; passed_through?: number
    digest?: string; coverage_digest?: string; blob?: string; reference?: string
    data?: string; images?: string[]; missing?: string[]; blocked_by?: string; platforms?: string[]
  }
}
export interface AuditPage { events: AuditEvent[]; next?: string; count?: number }

interface Finding {
  id: string; severity: string; class: string; url?: string
  summary?: string; fixed_in?: string[]; source?: string; aliases?: string[]
}
export interface Decision {
  version: string; effect: string; basis: string; reason: string; data: string
  digest?: string
  rule?: string; enforced: boolean; withhold: boolean; findings: Finding[]
  matched: { rule: string; action: string; outcome: string; lost_on?: string }[]
}
export interface Explanation {
  recorded?: AuditEvent
  package: PackageRef; policy_generation: number; findings_generation: number
  rules: Record<string, string>; decisions: Decision[]
}

export const effects = ['unknown', 'allow', 'warn', 'block']
export const bases = ['unknown', 'hard block', 'rule', 'baseline', 'unverified']
const severities = ['none', 'unrated', 'low', 'medium', 'high', 'critical']

export function scanStatus(ecosystem: string, data: string, imageScanningDisabled = false, when: 'current' | 'recorded' = 'current'): El {
  if (data === 'complete') return h('p', {}, ecosystem === 'helm' ? 'Checks complete for identified images.' : 'Scan complete.')
  if (data === 'pending' && ecosystem === 'oci' && imageScanningDisabled) {
    return h('p', { class: 'warning' }, when === 'recorded'
      ? 'No scan result was available.'
      : 'Image scanning is off. Scans require Trivy.')
  }
  if (data === 'pending') return h('p', { class: 'warning' }, 'Scan pending. Check again after the scan finishes.')
  return h('p', { class: 'warning' }, 'Incomplete scan coverage. Data ', data, '.')
}

export function stored(facts: Facts, request?: AuditEvent): El {
  const blob = request?.detail?.blob
  const reason = facts.reason
  const oversized = reason === 'artifact_too_large'
  return h('div', { class: 'stack' },
    ...(oversized ? [request
      ? h('div', { class: 'warning stack' },
        h('strong', {}, 'Download refused (HTTP 502)'),
        h('p', {}, blob
          ? 'This download exceeds the 4 GiB limit per blob. The total image size doesn’t count toward this limit.'
          : 'This package file exceeds the 4 GiB limit for a new cache entry.'),
        h('p', {}, 'Keep the request ID for reference.'),
        h('code', {}, reason))
      : h('strong', {}, 'HTTP 502 · 4 GiB limit exceeded')] : []),
    h('strong', {}, oversized ? 'Policy · ' : '', effects[facts.effect ?? 0] ?? 'unknown', ' · ', bases[facts.basis ?? 0] ?? 'unknown',
      facts.enforced ? '' : ' (report only)'),
    h('p', {}, reason && !(oversized && request) ? reason + ' · ' : '', 'Highest severity ', severities[facts.top_severity ?? 0] ?? 'unknown'),
    ...(oversized && blob ? [h('code', {}, 'Blob ', blob)] : []),
    ...(facts.rule ? [h('code', {}, 'Rule ', facts.rule)] : []),
    ...(facts.finding_ids?.length ? [h('p', {}, facts.finding_ids.join(', '))] : []))
}

export function osvLink(value?: string): string | null {
  if (!value?.startsWith('https://osv.dev/')) return null
  try {
    const u = new URL(value)
    return u.origin === 'https://osv.dev' ? u.href : null
  } catch {
    return null
  }
}

export function findingView(f: Finding): El {
  const href = osvLink(f.url)
  return h('article', { class: 'finding' },
    h('div', { class: 'line' }, h('strong', { class: 'severity ' + f.severity }, f.severity),
      href ? h('a', { href, target: '_blank', rel: 'noopener noreferrer' }, f.id) : h('strong', {}, f.id),
      h('small', {}, 'Source ', f.source || 'OSV')),
    h('p', {}, f.summary || f.class),
    ...(f.fixed_in?.length ? [h('p', {}, 'Fixed in ', f.fixed_in.join(', '))] : []))
}

export function liveDecision(d: Decision, rules: Record<string, string>, ecosystem: string, imageScanningDisabled = false): El {
  const reason = d.rule && Object.hasOwn(rules, d.rule) && rules[d.rule]
  const registry = ecosystem === 'oci' || ecosystem === 'helm'
  return h('section', { class: 'stack' },
    h('strong', {}, d.effect, ' · ', d.basis.replaceAll('_', ' '), d.enforced ? '' : ' (report only)'),
    h('p', {}, d.reason, registry ? '' : ' · Data ' + d.data),
    ...(d.digest && d.digest !== d.version ? [h('code', {}, ecosystem === 'helm' ? 'Coverage digest ' : 'Digest ', d.digest)] : []),
    ...(registry ? [scanStatus(ecosystem, d.data, imageScanningDisabled)] : []),
    ...(d.rule ? [h('code', {}, 'Rule ', d.rule)] : []),
    ...(reason ? [h('p', {}, reason)] : []),
    ...d.findings.map(findingView),
    ...(d.matched.length ? [h('details', {}, h('summary', {}, 'Rule evaluation'),
      ...d.matched.map(m => h('p', {}, h('code', {}, m.rule), ' ', m.action, ' · ', m.outcome,
        m.lost_on ? ' on ' + m.lost_on.replaceAll('_', ' ') : '')))] : []))
}

export function explainPath(repo: string, name: string, versions: string[], account?: string, requestID?: string): string {
  const query = new URLSearchParams({ repository: repo, package: name })
  for (const version of versions) query.append('version', version)
  if (account) query.set('account', account)
  if (requestID) query.set('request_id', requestID)
  return '/explain?' + query
}
