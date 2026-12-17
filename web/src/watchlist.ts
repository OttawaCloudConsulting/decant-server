// SPDX-License-Identifier: AGPL-3.0-or-later

import { api, ApiError } from './api.ts'
import { dayLabel, when } from './dashboards.ts'
import { ecosystemNames } from './decisions.ts'
import type { Report } from './developer-report.ts'
import { icon } from './icons.ts'
import { draw, type Page } from './request-page.ts'
import { h, type El } from './tree.ts'

interface Entry {
  cveID: string; vendorProject: string; product: string; vulnerabilityName: string; dateAdded: string
}
export interface Watchlist {
  entries: Entry[]; checked?: string; weekly: number; stale: boolean
}

interface Advisory {
  id: string; ecosystem: string; package: string; packages: number; modified: string; summary: string; source: string
}
export interface OSVWatchlist {
  entries: Advisory[]; stale?: string[]; unavailable?: string[]
}

const external = (href: string) => ({ href, target: '_blank', rel: 'noopener noreferrer' })
const catalog = 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog'

// Dotted meridians and three orbits behind the package mark. Decorative only.
function orbit() {
  const rings = Array.from({ length: 37 }, (_, i) => {
    const a = (i - 18) * Math.PI / 38
    return h('ellipse', { cx: '0', cy: String(122 * Math.sin(a)), rx: String(122 * Math.cos(a)),
      ry: String(39 * Math.cos(a)), 'stroke-dasharray': '0.5 5', 'stroke-width': '2.3', opacity: String(.78 - Math.abs(i - 18) / 38) })
  })
  return h('svg', { class: 'orbit', 'aria-hidden': 'true', viewBox: '-210 -135 420 270', fill: 'none', 'stroke-linecap': 'round' },
    h('defs', {}, h('linearGradient', { id: 'sphere', x1: '0', y1: '0', x2: '1', y2: '1' },
      h('stop', { offset: '0', class: 'first' }), h('stop', { offset: '1', class: 'last' }))),
    h('g', { stroke: 'url(#sphere)', transform: 'rotate(-28)' }, ...rings),
    ...[-25, 35, -57].map((angle, i) => h('g', { transform: 'rotate(' + angle + ')', stroke: 'currentColor' },
      h('ellipse', { rx: String(185 - i * 19), ry: String(59 + i * 16), opacity: '.46' }),
      h('circle', { cx: String((185 - i * 19) * (i === 1 ? -1 : 1)), cy: '0', r: '4', fill: 'currentColor' }))),
    h('circle', { r: '48', class: 'lens', stroke: 'currentColor' }),
    h('g', { transform: 'translate(-21 -21) scale(2.1)' }, icon('/pulled')))
}

export function watchView(canCheck: boolean) {
  return h('section', { class: 'watch panel' },
    h('div', { class: 'watch-head' }, orbit(),
      h('h2', {}, icon('shield'), 'Security watchlist'),
      h('p', {}, canCheck ? 'Compare both lists with your last 30 days of pulls.' : 'Critical package advisories and known exploits.'),
      ...(canCheck ? [h('button', { id: 'check-pulls', type: 'button', disabled: '' }, icon('/pulled'), 'Check my pulls')] : []),
      h('div', { id: 'match-status', role: 'status' })),
    h('div', { class: 'watch-body' },
      h('div', { id: 'osv-list' }, 'Loading critical package advisories…'),
      h('div', { id: 'cisa-list' }, 'Loading CISA watchlist…')))
}

function matches(ids: Set<string>, report: Report) {
  const hits = new Map<string, Set<string>>()
  for (const row of report.versions) {
    for (const finding of row.decision.findings) {
      for (const id of [finding.id, ...(finding.aliases ?? [])]) {
        if (!ids.has(id)) continue
        const versions = hits.get(id) ?? new Set<string>()
        versions.add(row.package.name + '@' + row.version)
        hits.set(id, versions)
      }
    }
  }
  return hits
}

function entry(href: string, name: string, title: string, id: string, date: string, label: string, affected?: Set<string>) {
  return h('li', {},
    h('a', external(href),
      h('div', { class: 'kev-name' }, h('strong', {}, name), h('small', { title }, title)),
      h('div', { class: 'kev-id' }, h('span', {}, id), h('time', { datetime: date, title: label + ' ' + date }, dayLabel(date))),
      icon('external')),
    ...(affected ? [h('a', { class: 'kev-match', href: '/pulled', 'data-route': '' },
      'In your pulls · ', [...affected].slice(0, 2).join(', '), affected.size > 2 ? ' and ' + (affected.size - 2) + ' more' : '', icon('arrow'))] : []))
}

function rows<T>(entries: T[], id: (e: T) => string, kind: 'advisories' | 'CVEs', report: Report | undefined, render: (e: T, hits?: Set<string>) => El) {
  const hits = report && matches(new Set(entries.map(id)), report)
  const items = entries.map(e => render(e, hits?.get(id(e))))
  return [
    ...(hits ? [h('p', { class: 'watch-result' }, items.length === 1
      ? (hits.size ? 'Found in your pulls.' : 'No match in your pulls.')
      : hits.size + ' of ' + items.length + ' ' + kind + ' matched your pulls.')] : []),
    h('ul', {}, ...items.slice(0, 5)),
    ...(items.length > 5 ? [h('details', { ...(hits?.size ? { open: '' } : {}) },
      h('summary', {}, h('span', {}, 'Show all ' + items.length), h('span', {}, 'Show fewer'), icon('down')),
      h('ul', {}, ...items.slice(5)))] : []),
  ]
}

const ecosystem = (key: string) => ecosystemNames[key] ?? key

export function osvView(feed: OSVWatchlist | null, report?: Report) {
  const entries = feed?.entries ?? []
  return h('section', {},
    h('div', { class: 'dash-head' }, h('h3', {}, 'Critical package vulnerabilities'),
      h('small', {}, 'OSV top 10 by last update')),
    ...(!feed ? [h('p', { role: 'status' }, 'Could not load OSV advisories. Try refreshing.')] : []),
    ...(feed?.unavailable?.length ? [h('p', { class: 'warning' }, 'OSV data unavailable for ', feed.unavailable.map(ecosystem).join(', '), '. Refresh after the feeds sync.')] : []),
    ...(feed?.stale?.length ? [h('p', { class: 'warning' }, 'Showing stale OSV data for ', feed.stale.map(ecosystem).join(', '), '.')] : []),
    ...(feed && !entries.length && !feed.unavailable?.length ? [h('p', {}, 'No critical advisories in the configured package feeds.')] : []),
    ...(entries.length ? rows(entries, e => e.id, 'advisories', report, (e, hits) => {
      const name = ecosystem(e.ecosystem) + ' · ' + e.package + (e.packages > 1 ? ' and ' + (e.packages - 1) + ' more' : '')
      return entry('https://osv.dev/vulnerability/' + encodeURIComponent(e.id), name, e.summary, e.id, e.modified, 'Updated', hits)
    }) : []),
    h('small', { class: 'watch-note' }, h('a', external('https://osv.dev/'), 'OSV', icon('external')),
      ...[...new Set(entries.map(e => e.source))].map(source => ' · ' + source)))
}

export function cisaView(feed: Watchlist | null, report?: Report) {
  const available = feed?.entries.length && feed.checked
  return h('section', {},
    h('div', { class: 'dash-head' }, h('h3', {}, 'Latest from CISA'),
      ...(available ? [h('small', {}, feed.weekly + ' added in the last 7 days')] : [])),
    h('small', { class: 'watch-source' }, h('a', external(catalog), 'Known exploited vulnerabilities', icon('external'))),
    ...(!available ? [h('p', { role: 'status' }, 'CISA feed unavailable. Open the catalog above or try again later.')] : [
      ...(feed.stale ? [h('p', { class: 'warning' }, 'Refresh failed. Showing cached data.')] : []),
      ...rows(feed.entries, e => e.cveID, 'CVEs', report, (e, hits) => {
        const product = e.product.toLowerCase().startsWith(e.vendorProject.toLowerCase()) ? e.product : e.vendorProject + ' ' + e.product
        const prefix = e.vulnerabilityName.indexOf(e.product + ' ')
        const title = prefix >= 0 && (e.vendorProject + ' ').startsWith(e.vulnerabilityName.slice(0, prefix))
          ? e.vulnerabilityName.slice(prefix + e.product.length + 1) : e.vulnerabilityName
        return entry('https://nvd.nist.gov/vuln/detail/' + encodeURIComponent(e.cveID), product,
          title.replace(/ Vulnerability$/, ''), e.cveID, e.dateAdded, 'Added', hits)
      }),
      h('small', { class: 'watch-note' }, 'CISA KEV · Checked ', when(available), ' UTC'),
    ]))
}

export function coverageNotice(report: Report) {
  const incomplete = report.skipped.length || report.skipped_omitted || report.versions.some(v => v.decision.data !== 'complete') ||
    (report.pruned_before && report.since && Date.parse(report.pruned_before) > Date.parse(report.since))
  return incomplete ? 'Coverage is incomplete.' : ''
}

export async function loadWatchlist(panel: HTMLElement, { me, signal, fail }: Page) {
  draw(panel, watchView(me.permissions.includes('explain_own')))
  const button = panel.querySelector<HTMLButtonElement>('#check-pulls')
  const status = panel.querySelector<HTMLElement>('#match-status')!
  const packages = panel.querySelector<HTMLElement>('#osv-list')!
  const cisa = panel.querySelector<HTMLElement>('#cisa-list')!
  let report: Report | undefined
  let osv: OSVWatchlist | null = null
  let kev: Watchlist | null = null

  async function load<T>(path: string): Promise<T | null> {
    try {
      return await api<T>('/dashboards/' + path, 'GET', undefined, signal)
    } catch (error) {
      if (signal.aborted || error instanceof ApiError && error.status === 401) throw error
      return null
    }
  }
  if (button) button.onclick = async () => {
    button.disabled = true
    status.textContent = 'Checking your last 30 days of pulls…'
    try {
      report = await api<Report>('/pulled', 'GET', undefined, signal)
      if (signal.aborted || !button.isConnected) return
      status.textContent = coverageNotice(report)
      if (osv) draw(packages, osvView(osv, report))
      if (kev) draw(cisa, cisaView(kev, report))
      button.disabled = false
      button.focus({ preventScroll: true })
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) return fail(error)
      status.textContent = 'Could not check your pulls. Try again.'
      button.disabled = false
    }
  }
  await Promise.all([
    load<OSVWatchlist>('osv').then(data => {
      osv = data
      if (!signal.aborted) draw(packages, osvView(data, report))
      if (button && data?.entries.length && !kev?.entries.length) button.disabled = false
    }),
    load<Watchlist>('kev').then(data => {
      kev = data
      if (!signal.aborted) draw(cisa, cisaView(data, report))
      if (button && data?.entries.length && !osv?.entries.length) button.disabled = false
    }),
  ])
}
