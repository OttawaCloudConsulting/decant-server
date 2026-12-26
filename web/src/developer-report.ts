// SPDX-License-Identifier: AGPL-3.0-or-later

import { api, ApiError } from './api.ts'
import { retentionNotice } from './audit-trail.ts'
import { ecosystemNames, osvLink, scanStatus, type Decision, type PackageRef, type Repositories } from './decisions.ts'
import { fixes, matchingRows, pulledControls, pulledHeadings, severityOrder, type Filter } from './pulled-filters.ts'
import { addRuleButton, packageDraft } from './rule-draft.ts'
import { h, type Child, type El } from './tree.ts'

export const pageSize = 100
export const checkLimit = 8 << 20

export interface Row {
  repository: string; package: PackageRef; version: string; severity: string
  credential?: string; first_at?: string; last_served_at?: string; served?: number
  entries?: string[]; decision: Decision
}
export interface Report {
  imageScanningDisabled?: boolean
  addRule?: boolean
  account: string; since?: string; pruned_before?: string; severities: Record<string, number>
  versions: Row[]; skipped: { entry: string; reason: string }[]; skipped_omitted?: number
}
export interface Visible { rows: Row[]; matches: number; page: number; pages: number; imageScanningDisabled?: boolean; addRule?: boolean }
export type Kind = 'pulled' | 'check'

type Finding = Decision['findings'][number]

const count = (n: number) => n.toLocaleString('en-US')
const known = (severity: string) => (severityOrder as readonly string[]).includes(severity) ? severity : 'unrated'
const external = (href: string, text: string) => h('a', { href, target: '_blank', rel: 'noopener noreferrer' }, text)

function day(iso?: string): Child {
  return iso ? h('time', { datetime: iso }, iso.slice(0, 10)) : ''
}

export function severityChart(counts: Record<string, number>, selected?: string[]): El {
  const total = severityOrder.reduce((sum, s) => sum + (counts[s] ?? 0), 0)
  return h('figure', { class: 'chart panel' },
    h('figcaption', {}, h('strong', {}, count(total)), total === 1 ? ' version by highest severity' : ' versions by highest severity'),
    h('ul', {}, ...severityOrder.map(s => {
      const bar = [
        h('span', { class: 'severity ' + s }, s),
        h('progress', { max: String(Math.max(total, 1)), value: String(counts[s] ?? 0), 'aria-hidden': 'true' }),
        h('span', { class: 'count' }, count(counts[s] ?? 0)),
      ]
      return h('li', { 'data-severity': s }, ...(selected
        ? [h('button', { type: 'button', 'data-level': s, 'aria-pressed': String(selected.includes(s)) }, ...bar)] : bar))
    })))
}

export function visible(report: Report, filter: Filter): Visible {
  const matching = matchingRows(report.versions, filter)
  const pages = Math.max(1, Math.ceil(matching.length / pageSize))
  const page = Math.min(Math.max(0, filter.page), pages - 1)
  return { rows: matching.slice(page * pageSize, (page + 1) * pageSize), matches: matching.length, page, pages,
    imageScanningDisabled: report.imageScanningDisabled ?? false, addRule: report.addRule ?? false }
}

export function summary(v: Visible, total: number): El {
  if (!v.matches) return h('span', {}, 'No versions match this filter.')
  const first = v.page * pageSize + 1
  return h('span', {}, 'Showing ', count(first), '–', count(first + v.rows.length - 1), ' of ', count(v.matches),
    v.matches === total ? ' ' : ' matching ', v.matches === 1 ? 'version' : 'versions')
}

function finding(f: Finding): El {
  const href = osvLink(f.url)
  return h('li', {},
    h('span', { class: 'severity ' + known(f.severity) }, f.severity), ' ',
    href ? external(href, f.id) : h('span', {}, f.id),
    h('small', {}, ' via ', f.source || 'OSV'),
    ...(f.summary ? [h('span', { class: 'summary' }, f.summary)] : []))
}

function row(kind: Kind, r: Row, { imageScanningDisabled, addRule }: Visible): El {
  const d = r.decision
  const fixed = fixes(r)
  return h('tr', {},
    h('th', { scope: 'row' }, h('code', {}, r.package.name), h('small', {}, r.package.ecosystem, ' · ', r.repository)),
    h('td', {}, h('code', {}, r.version)),
    h('td', {}, h('span', { class: 'severity ' + known(r.severity) }, r.severity)),
    h('td', {}, h('strong', { class: 'effect-' + (['allow', 'warn', 'block'].includes(d.effect) ? d.effect : 'unknown') }, d.effect),
      ' ', d.reason.replaceAll('_', ' '), d.enforced ? '' : ' (report only)'),
    h('td', {},
      ...(r.package.ecosystem === 'oci' || r.package.ecosystem === 'helm' ? [scanStatus(r.package.ecosystem, d.data, imageScanningDisabled)] : []),
      d.findings.length ? h('ul', { class: 'findings' }, ...d.findings.map(finding)) : d.data === 'complete' ? 'No findings' : 'No findings available'),
    h('td', {}, fixed || (d.findings.length ? 'No fix listed' : '')),
    ...(kind === 'pulled'
      ? [h('td', {}, day(r.last_served_at), ...(r.first_at ? [h('small', {}, 'first ', day(r.first_at))] : [])),
        h('td', { class: 'number' }, count(r.served ?? 0))]
      : [h('td', {}, (r.entries ?? []).join(', '))]),
    ...(addRule ? [h('td', {}, addRuleButton(packageDraft(r.repository, r.package, r.version, d.digest)))] : []))
}

export function tableBody(kind: Kind, v: Visible): El {
  return h('tbody', {}, ...v.rows.map(r => row(kind, r, v)))
}

export function pager(v: Visible): El {
  return h('nav', { class: 'line pager', 'aria-label': 'Pages', ...(v.pages <= 1 ? { hidden: '' } : {}) },
    ...(v.pages > 1 ? [
      h('button', { type: 'button', 'data-page': 'previous', ...(v.page === 0 ? { disabled: '' } : {}) }, 'Previous'),
      h('span', {}, 'Page ', count(v.page + 1), ' of ', count(v.pages)),
      h('button', { type: 'button', 'data-page': 'next', ...(v.page === v.pages - 1 ? { disabled: '' } : {}) }, 'Next'),
    ] : []))
}

export function rowsView(kind: Kind, v: Visible, filter: Filter = { query: '', severities: [], page: 0 }): El {
  const heads = kind === 'pulled' ? pulledHeadings(filter)
    : ['Package', 'Version', 'Severity', 'Decision', 'Findings', 'Fixed in', 'Lockfile entries'].map(t => h('th', { scope: 'col' }, t))
  if (v.addRule) heads.push(h('th', { scope: 'col' }, 'Rule'))
  return h('div', { class: 'stack' },
    ...(v.rows.length || kind === 'pulled' ? [h('div', { class: 'table-scroll', role: 'region', 'aria-label': 'Versions', tabindex: '0' },
      h('table', {}, h('thead', {}, h('tr', {}, ...heads)), tableBody(kind, v)))] : []),
    pager(v))
}

// The answer lists only the first skipped entries of a large file, and counts the rest in omitted.
function skippedView(skipped: Report['skipped'], omitted = 0): El[] {
  const total = skipped.length + omitted
  if (!total) return []
  return [h('details', { class: 'panel' },
    h('summary', {}, count(total), total === 1 ? ' entry skipped' : ' entries skipped'),
    ...(omitted ? [h('p', {}, 'The first ', count(skipped.length), ' are listed.')] : []),
    h('ul', { class: 'skipped' }, ...skipped.map(s => h('li', {}, h('code', {}, s.entry), ' ', s.reason))))]
}

export function reportView(kind: Kind, report: Report, filter: Filter): El {
  const v = visible(report, filter)
  if (!report.versions.length) {
    return h('div', { class: 'stack' },
      h('p', { class: 'panel' }, kind === 'pulled'
        ? 'You pulled no packages through Decant in the last 30 days.'
        : 'Decant found no entries it could check in this file.'),
      ...skippedView(report.skipped, report.skipped_omitted))
  }
  return h('div', { class: 'stack' },
    severityChart(report.severities, kind === 'pulled' ? filter.severities : undefined),
    h('p', { class: 'credit' }, 'Advisories from ', external('https://osv.dev/', 'OSV.dev'), ' and the source that each finding names.'),
    kind === 'pulled' ? pulledControls(filter) : h('div', { class: 'line filters', role: 'search', 'aria-label': 'Filter versions' },
      h('label', {}, 'Package', h('input', { id: 'filter-package', type: 'search', value: filter.query, autocomplete: 'off', spellcheck: 'false' })),
      h('label', {}, 'Severity', h('select', { id: 'filter-severity' },
        h('option', { value: '' }, 'All severities'),
        ...severityOrder.map(s => h('option', { value: s, ...(filter.severities.includes(s) ? { selected: '' } : {}) }, s))))),
    h('p', { id: 'showing', role: 'status' }, summary(v, report.versions.length)),
    h('div', { id: 'rows' }, rowsView(kind, v, filter)),
    ...skippedView(report.skipped, report.skipped_omitted))
}

export function pulledView(report: Report | null, filter: Filter, error?: string): El {
  return h('section', { class: 'stack developer' },
    h('div', { class: 'line heading' }, h('h1', {}, 'Pulled packages'),
      h('button', { type: 'button', id: 'refresh', ...(!report && !error ? { disabled: '' } : {}) }, 'Refresh')),
    h('p', {}, 'Each version you pulled in the last 30 days, decided by the current policy and advisories',
      ...(report?.since ? [' (since ', day(report.since), ')'] : []), '.'),
    ...retentionNotice(report?.pruned_before),
    error ? h('p', { class: 'error', role: 'alert' }, error)
      : report ? reportView('pulled', report, filter)
      : h('p', { class: 'panel', 'aria-busy': 'true' }, 'Loading pulled packages…'))
}

const formats = [
  ['package-lock', 'npm package-lock.json'],
  ['requirements', 'pip requirements.txt (== pins)'],
  ['cyclonedx', 'CycloneDX JSON SBOM'],
] as const

export function byEcosystem(config: Repositories): [string, string[]][] {
  const groups = new Map<string, string[]>()
  for (const r of config.repositories) groups.set(r.ecosystem, [...groups.get(r.ecosystem) ?? [], r.id])
  return [...groups]
}

export function checkView(config: Repositories): El {
  const groups = byEcosystem(config).filter(([eco]) => eco !== 'oci' && eco !== 'helm')
  return h('section', { class: 'stack developer' },
    h('h1', {}, 'Check a lockfile or SBOM'),
    h('p', {}, 'Decant decides each entry as it would for your next install. It records nothing and does not keep the file.'),
    h('form', { id: 'check-file', class: 'panel stack' },
      h('label', {}, 'Format', h('select', { name: 'format' }, ...formats.map(([value, label]) => h('option', { value }, label)))),
      groups.length
        ? h('fieldset', { class: 'stack' }, h('legend', {}, 'Decide entries in'),
          ...groups.map(([eco, ids]) => {
            const name = ecosystemNames[eco] ?? eco
            return h('label', {}, name + ' repository', h('select', { name: 'repository' },
              ...ids.map(id => h('option', { value: id }, id)), h('option', { value: '' }, 'Skip ' + name + ' entries')))
          }))
        : h('p', { class: 'warning' }, 'No repositories support these file formats, so Decant skips every entry.'),
      h('label', {}, 'File', h('input', { type: 'file', name: 'file', required: '' })),
      h('small', {}, 'Up to 8 MiB, sent as it is.'),
      h('div', { id: 'check-status', role: 'status' }),
      h('button', { class: 'primary' }, 'Check file')),
    h('div', { id: 'report', class: 'stack' }))
}

export function checkPath(format: string, repositories: readonly string[]): string {
  const query = new URLSearchParams({ format })
  for (const id of repositories) query.append('repository', id)
  return '/check?' + query
}

export function checkFile(file: Blob, format: string, repositories: readonly string[], signal?: AbortSignal): Promise<Report> {
  if (file.size > checkLimit) return Promise.reject(new ApiError(413, '', null))
  return api<Report>(checkPath(format, repositories), 'POST', file, signal)
}

export function denied(title: string): El {
  return h('section', { class: 'panel stack' }, h('h1', {}, title),
    h('p', { role: 'alert' }, 'Your roles do not allow ', title, '. Ask an administrator for the Developer role if you need it.'))
}

export function problem(error: unknown, feature: string): string {
  if (error instanceof ApiError) {
    if (error.status === 413) return 'This file is over 8 MiB, the most that Decant checks. Check a smaller lockfile or SBOM.'
    if (error.status === 415) return 'Decant cannot read this format. Choose package-lock, requirements or CycloneDX.'
    if ((error.status === 404 && error.message === '404 page not found') ||
        (error.status === 405 && error.message === 'Method Not Allowed')) {
      return 'This Decant server does not offer ' + feature + '. It may run an older version.'
    }
  }
  return error instanceof Error ? error.message : 'Request failed. Try again.'
}
