// SPDX-License-Identifier: AGPL-3.0-or-later

import { api } from './api.ts'
import { bases, effects, type Decision, type Facts } from './decisions.ts'
import { copyText } from './desktop.ts'
import { draw, type Page } from './request-page.ts'
import { h, type El } from './tree.ts'

const board = 'https://github.com/OttawaCloudConsulting/decant-server'
// GitHub and the proxies on the way limit a URL's length, so longer details are pasted instead.
const budget = 2048

// Each key is the id of a field in .github/ISSUE_TEMPLATE/bug.yml, which GitHub fills from the query.
const labels = { edition: 'Decant edition', version: 'Decant version', environment: 'Environment', decision: 'Package decision' }
type Field = keyof typeof labels
export type Details = Partial<Record<Field, string>>

export interface BugReport {
  edition: string
  version: string
  url?: string
  web_engine?: string
  environment: string[]
}

// The desktop app's opener refuses some characters that encodeURIComponent leaves alone.
function encode(value: string): string {
  return encodeURIComponent(value).replace(/[!'()*~]/g, c => '%' + c.charCodeAt(0).toString(16).toUpperCase())
}

// issueURL opens the public form with details filled in. Over the budget, it keeps only the edition
// and version, and reports that the rest must be pasted.
export function issueURL(details: Details): { url: string; short: boolean } {
  const link = (fields: Field[]) => board + '/issues/new?template=bug.yml' +
    fields.map(field => details[field] ? '&' + field + '=' + encode(details[field]) : '').join('')
  const url = link(['edition', 'version', 'environment', 'decision'])
  if (url.length <= budget) return { url, short: false }
  const head = link(['edition', 'version'])
  return { url: head.length <= budget ? head : link([]), short: true }
}

export function detailsText(details: Details): string {
  return (Object.keys(labels) as Field[]).filter(field => details[field])
    .map(field => labels[field] + ':\n' + details[field]).join('\n\n')
}

// Edge also claims to be Chrome, and both claim to be Safari, so the order matters.
const browsers: [string, RegExp][] = [
  ['Edge', /Edg\/([\d.]+)/], ['Firefox', /Firefox\/([\d.]+)/], ['Chrome', /Chrome\/([\d.]+)/], ['Safari', /Version\/([\d.]+).* Safari\//],
]

export function browserName(agent: string): string {
  for (const [name, pattern] of browsers) {
    const version = pattern.exec(agent)?.[1]
    if (version) return name + ' ' + version
  }
  return 'unknown'
}

// decisionText describes a package decision with fixed words only: no package, version,
// repository, rule, finding or request.
export function decisionText(recorded?: Facts, data?: string, current?: Decision): string {
  const line = (when: string, effect: string | undefined, basis: string | undefined, reason: string | undefined, enforced: boolean | undefined, state: string | undefined) =>
    when + ': ' + [effect, basis?.replaceAll('_', ' '), reason, enforced ? 'enforced' : 'report-only', state && 'data ' + state].filter(Boolean).join(', ')
  return [
    ...(recorded ? [line('Recorded', effects[recorded.effect ?? -1], bases[recorded.basis ?? -1], recorded.reason, recorded.enforced, data)] : []),
    ...(current ? [line('Current', current.effect, current.basis, current.reason, current.enforced, current.data)] : []),
  ].join('\n')
}

export function bugReportLink(label: string, decision = ''): El {
  return h('a', { href: '/report-bug' + (decision && '?decision=' + encodeURIComponent(decision)), 'data-route': '' }, label)
}

export function bugReportView(report: BugReport, details: Details): El {
  const external = (href: string, label: string, attrs = {}) => h('a', { href, target: '_blank', rel: 'noopener noreferrer', ...attrs }, label)
  return h('form', { class: 'stack', id: 'bug-report' },
    h('h1', {}, 'Report a bug'),
    h('p', { class: 'warning' }, 'Do not report a vulnerability here. That includes a package that Decant served when policy should have blocked it. Use ',
      external(board + '/security/advisories/new', 'private vulnerability reporting'), '.'),
    h('section', { class: 'panel stack' },
      h('h2', {}, 'Review the details'),
      h('p', {}, report.url
        ? 'Your administrator sends bug reports to an internal tracker. Its link carries none of these details. Copy them if you want to include them.'
        : 'The link to GitHub carries exactly what these boxes hold. Change or remove anything you do not want to share.'),
      ...(Object.keys(labels) as Field[]).filter(field => details[field] !== undefined).map(field => h('label', {}, labels[field],
        field === 'edition' || field === 'version' ? h('input', { name: field, value: details[field]!, autocomplete: 'off' })
          : h('textarea', { name: field, rows: String(details[field]!.split('\n').length + 1), spellcheck: 'false' }, details[field]!))),
      h('div', { class: 'line' },
        h('button', { type: 'button', 'data-bug': 'clear' }, 'Remove all details'),
        h('button', { type: 'button', 'data-bug': 'details' }, 'Copy diagnostics'))),
    h('section', { class: 'panel stack' },
      h('h2', {}, report.url ? 'Open the tracker' : 'Open the form on GitHub'),
      ...(report.url ? [] : [
        h('p', {}, 'Opening the link sends the details above to GitHub, even if you never submit the issue. They stay in your browser history and may appear in proxy logs.'),
        h('p', {}, 'The issue is public. Files that you attach upload as soon as you add them.')]),
      h('p', {}, 'Before you paste errors, commands, logs or screenshots, replace request IDs, private package names, internal URLs, credentials and home-directory paths.'),
      h('p', { class: 'warning', id: 'bug-short', hidden: '' }, 'These details are too long for the link. Select Copy diagnostics, then paste them into the form.'),
      h('input', { id: 'bug-url', readonly: '', 'aria-label': 'Link', value: '' }),
      h('div', { class: 'line' },
        external(report.url ?? board, report.url ? 'Open tracker' : 'Open on GitHub', { id: 'bug-open', class: 'provider' }),
        h('button', { type: 'button', 'data-bug': 'link' }, 'Copy link'),
        h('button', { type: 'button', 'data-bug': 'cancel' }, 'Cancel')),
      h('small', { role: 'status' })))
}

export async function bugReportPage({ signal, navigate }: Page) {
  const report = await api<BugReport>('/bug-report', 'GET', undefined, signal)
  if (signal.aborted) return
  const decision = new URLSearchParams(location.search).get('decision')
  const browser = browserName(navigator.userAgent)
  // Only WebView2 leaves its version to the user agent, where it is Edge's.
  const engine = report.edition.startsWith('Desktop') ? 'web engine: ' + (report.web_engine || browser.replace('Edge', 'WebView2')) : 'browser: ' + browser
  const content = document.getElementById('content')!
  draw(content, bugReportView(report, {
    edition: report.edition, version: report.version, environment: [...report.environment, engine].join('\n'), ...(decision ? { decision } : {}),
  }))
  const form = content.querySelector<HTMLFormElement>('#bug-report')!
  const url = form.querySelector<HTMLInputElement>('#bug-url')!
  const status = form.querySelector<HTMLElement>('[role=status]')!
  const details = (): Details => Object.fromEntries(Array.from(new FormData(form), ([name, value]) => [name, String(value).replaceAll('\r\n', '\n').trim()]))
  const refresh = () => {
    const link = report.url ? { url: report.url, short: false } : issueURL(details())
    url.value = link.url
    form.querySelector<HTMLAnchorElement>('#bug-open')!.href = link.url
    form.querySelector<HTMLElement>('#bug-short')!.hidden = !link.short
  }
  refresh()
  form.oninput = refresh
  form.onsubmit = event => event.preventDefault()
  form.onclick = async event => {
    const action = event.target instanceof Element && event.target.closest<HTMLElement>('[data-bug]')?.dataset.bug
    if (action === 'cancel') navigate('/')
    if (action === 'clear') {
      form.querySelectorAll<HTMLInputElement | HTMLTextAreaElement>('[name]').forEach(field => { field.value = '' })
      refresh()
    }
    if (action !== 'link' && action !== 'details') return
    try {
      await copyText(action === 'link' ? url.value : detailsText(details()))
      status.textContent = action === 'link' ? 'Link copied.' : 'Diagnostics copied.'
    } catch {
      if (action === 'link') url.select()
      status.textContent = action === 'link' ? 'Link selected. Copy it from the box.' : 'Could not copy. Select the text in each box instead.'
    }
  }
}
