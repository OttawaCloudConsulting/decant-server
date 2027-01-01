// SPDX-License-Identifier: AGPL-3.0-or-later

import { api, ApiError, tagged, type Account } from './api.ts'
import type { Repositories } from './decisions.ts'
import { bugReportLink } from './bug-report.ts'
import { can } from './rules.ts'
import { h, type Child, type El } from './tree.ts'

export interface Thresholds { block_at?: string; warn_at?: string; unrated_as?: string }
export interface Settings {
  hard_block_classes: string[]
  thresholds: Record<string, Thresholds>
  precedence: string[]
  failure_mode: Record<string, string>
  max_data_age: Record<string, string>
  report_only: Record<string, boolean>
}

export interface Rows { thresholds: string[]; failure: string[]; ages: string[]; repos: string[] }

export interface SettingsForm {
  enabled: ReadonlySet<string>
  read: (name: string) => string | boolean | undefined
}

const severities: [string, string][] = [['', 'Not set'], ['low', 'Low'], ['medium', 'Medium'], ['high', 'High'], ['critical', 'Critical']]
const classes: [string, string][] = [['malware', 'Malware'], ['vulnerability', 'Vulnerability']]
const criteria: [string, string][] = [
  ['more_specific_target', 'More specific target'], ['narrower_scope', 'Narrower scope'],
  ['block_over_allow', 'Block over allow'], ['newer_rule', 'Newer rule'],
]
const modes: [string, string][] = [['fail_open', 'Fail open (serve)'], ['fail_closed', 'Fail closed (refuse)']]
const ordinals = ['First', 'Second', 'Third', 'Fourth']

export function loadSettings(signal?: AbortSignal) {
  return tagged<Settings>('/settings', signal)
}

export function saveSettings(settings: Settings, etag: string, signal?: AbortSignal) {
  return api<Settings>('/settings', 'PUT', settings, signal, { 'If-Match': etag })
}

export function nextGenerationTag(etag: string): string {
  const match = /^"(\d+)"$/.exec(etag)
  return match ? `"${BigInt(match[1]!) + 1n}"` : ''
}

export function rowsOf(settings: Settings, config: Repositories): Rows {
  const ecosystems = config.repositories.map(r => r.ecosystem)
  const keys = (extra: object) => ['', ...[...new Set([...ecosystems, ...Object.keys(extra)])].filter(Boolean).sort()]
  return {
    thresholds: keys(settings.thresholds), failure: keys(settings.failure_mode), ages: keys(settings.max_data_age),
    repos: config.repositories.map(r => r.id),
  }
}

function options(list: [string, string][], selected: string): El[] {
  return list.map(([value, text]) => h('option', { value, ...(value === selected ? { selected: '' } : {}) }, text))
}

function choose(name: string, label: string, list: [string, string][], selected: string): El {
  return h('select', { name, 'aria-label': label }, ...options(list, selected))
}

function ecosystem(key: string): string {
  return key || 'Default'
}

function group(id: string, title: string, enabled: boolean, lock: string, ...kids: Child[]): El {
  return h('fieldset', { id, class: 'panel stack', ...(enabled ? {} : { disabled: '' }) },
    h('legend', {}, title), ...(enabled ? [] : [h('small', { class: 'lock' }, lock)]), ...kids)
}

export function cacheControls(confirm = false) {
  return h('div', { class: 'line' }, ...(confirm ? [
    h('strong', {}, 'Clear all cached downloads?'),
    h('button', { type: 'button', 'data-cache': 'cancel' }, 'Cancel'),
    h('button', { type: 'button', class: 'danger', 'data-cache': 'confirm' }, 'Confirm purge'),
  ] : [h('button', { type: 'button', class: 'danger', 'data-cache': 'ask' }, 'Purge cache')]))
}

// cacheSize names the cache's size on disk: MB below 1 GB and GB from there, rounded down.
// A missing size means the read has not answered yet.
export function cacheSize(usage?: number | 'failed'): string {
  if (usage === undefined) return 'Calculating…'
  if (usage === 'failed') return 'Unavailable. Reload to try again.'
  if (usage >= 1e9) return (Math.floor(usage / 1e7) / 100).toFixed(2) + ' GB'
  if (usage >= 1e5) return (Math.floor(usage / 1e5) / 10).toFixed(1) + ' MB'
  return usage > 0 ? 'Less than 0.1 MB' : '0 MB'
}

export interface UpdateStatus {
  current: string
  latest?: string
  state: 'unknown' | 'current' | 'available' | 'downloading' | 'ready' | 'installing'
  received?: number
  total?: number
  error?: string
  blocker?: string
  url?: string
}

function megabytes(bytes: number): string {
  return (bytes / 1e6).toFixed(1) + ' MB'
}

// updateView shows the running and latest versions and the one step that moves toward the latest.
// A missing status means the check has not answered yet.
export function updateView(status?: UpdateStatus): El {
  const s = status
  const percent = s?.total ? Math.min(100, Math.floor((s.received ?? 0) / s.total * 100)) : 0
  const message = !s ? 'Checking for updates…'
    : s.state === 'current' ? 'Decant is up to date.'
      : s.state === 'available' ? `Version ${s.latest} is available.`
        : s.state === 'downloading' ? `Downloading ${megabytes(s.received ?? 0)} of ${megabytes(s.total ?? 0)} (${percent}%)…`
          : s.state === 'ready' ? `Version ${s.latest} is downloaded and ready to install. Decant closes and reopens to finish.`
            : s.state === 'installing' ? 'Installing. Decant closes and reopens in a moment…'
              : 'Could not check for the latest version.'
  const step = !s ? [] : s.state === 'available'
    ? [h('button', { type: 'button', class: 'primary', 'data-update': 'download', ...(s.blocker ? { disabled: '' } : {}) }, 'Download')]
    : s.state === 'downloading' ? [h('button', { type: 'button', disabled: '' }, 'Downloading…')]
      : s.state === 'ready' ? [h('button', { type: 'button', class: 'primary', 'data-update': 'install' }, 'Install')]
        : s.state === 'installing' ? [h('button', { type: 'button', disabled: '' }, 'Installing…')]
          : [h('button', { type: 'button', 'data-update': 'check' }, 'Check again')]
  return h('section', { class: 'panel stack', id: 'update-panel' },
    h('h2', {}, 'Updates'),
    h('dl', { class: 'versions' },
      h('dt', {}, 'Current version'), h('dd', {}, s ? (/^\d/.test(s.current) ? s.current : 'Development build') : '…'),
      h('dt', {}, 'Latest version'), h('dd', {}, s?.latest ?? (s ? 'Unknown' : '…'))),
    h('p', { id: 'update-message', role: 'status' }, message),
    ...(s?.state === 'downloading' ? [h('progress', { max: String(s.total ?? 0), value: String(s.received ?? 0), 'aria-label': 'Download progress' })] : []),
    ...(s?.blocker && s.state === 'available' ? [h('p', { class: 'warning' }, s.blocker)] : []),
    ...(s?.error ? [h('p', { class: 'error', role: 'alert' }, s.error)] : []),
    h('div', { class: 'line', id: 'update-controls' }, ...step,
      ...(s?.url && (s.state === 'available' || s.state === 'ready')
        ? [h('a', { href: s.url, target: '_blank', rel: 'noreferrer' }, 'Release notes')] : [])))
}

export function settingsView(me: Account, settings: Settings, config: Repositories, update?: UpdateStatus): El {
  const rows = rowsOf(settings, config)
  const thresholds = can(me, 'write_policy'), admin = can(me, 'administer')
  const adminOnly = thresholds ? 'Administrator only.' : 'Read only.'
  const fallback = settings.thresholds[''] ?? {}
  return h('section', { class: 'policy stack' },
    h('div', { class: 'line' }, h('h1', {}, 'Settings'),
      h('button', { type: 'button', class: 'refresh', 'data-reload': '' }, 'Reload'), ...(me.bug_reports ? [bugReportLink('Report a bug')] : [])),
    ...(me.desktop ? [h('div', { id: 'update' }, updateView(update))] : []),
    ...(me.desktop ? [h('section', { class: 'panel stack' },
      h('h2', {}, 'Local cache'),
      h('p', {}, 'Remove cached Docker images, packages and metadata from Decant. Future pulls download them again. Docker’s own images, your rules and pull history stay intact.'),
      h('dl', { class: 'versions' }, h('dt', {}, 'Size on disk'), h('dd', { id: 'cache-size' }, cacheSize())),
      h('div', { id: 'cache-controls' }, cacheControls()),
      h('div', { id: 'cache-status', role: 'status' }))] : []),
    h('p', { class: 'note' }, 'Settings apply to every request as soon as they are saved. They are not dry-run: preview a rule change on the ',
      h('a', { href: '/rules', 'data-route': '' }, 'Rules'), ' page instead.'),
    h('div', { id: 'settings-status', 'aria-live': 'polite' }),
    h('form', { id: 'settings-form', class: 'settings-grid' },
      group('thresholds', 'Severity thresholds', thresholds, 'Read only.',
        h('p', {}, 'A finding at or above Block at blocks the version, and at or above Warn at warns. Unrated findings count as Unrated as.'),
        h('div', { class: 'table-wrap' }, h('table', {},
          h('thead', {}, h('tr', {}, ...['Ecosystem', 'Own', 'Block at', 'Warn at', 'Unrated as'].map(c => h('th', { scope: 'col' }, c)))),
          h('tbody', {}, ...rows.thresholds.map((key, i) => {
            const own = settings.thresholds[key]
            const t = own ?? fallback
            return h('tr', {},
              h('th', { scope: 'row' }, ecosystem(key)),
              h('td', {}, i ? h('input', { type: 'checkbox', name: `own-${i}`, 'aria-label': 'Own thresholds for ' + key, ...(own ? { checked: '' } : {}) }) : ''),
              h('td', {}, choose(`block-${i}`, 'Block at, ' + ecosystem(key), severities, t.block_at ?? '')),
              h('td', {}, choose(`warn-${i}`, 'Warn at, ' + ecosystem(key), severities, t.warn_at ?? '')),
              h('td', {}, choose(`unrated-${i}`, 'Unrated as, ' + ecosystem(key), severities, t.unrated_as ?? '')))
          })))),
        h('small', {}, 'An ecosystem without its own thresholds uses the default row.')),
      group('report-only', 'Report-only repositories', admin, adminOnly,
        h('p', { class: 'warning' }, 'Report-only records every decision without applying it, hard blocks included: ',
          'while a repository is report-only, Decant serves malware and versions that a hard-block rule blocks, and only records the block. ',
          'It never relaxes authentication, integrity or audit failures.'),
        ...(rows.repos.length ? rows.repos.map((repo, i) => h('label', { class: 'check' },
          h('input', { type: 'checkbox', name: `report-${i}`, ...(settings.report_only[repo] ? { checked: '' } : {}) }), repo))
          : [h('p', {}, 'No repositories are configured.')])),
      group('hard-block', 'Hard-block classes', admin, adminOnly,
        h('p', {}, 'A finding in a hard-block class blocks the version before any rule or threshold.'),
        ...classes.map(([value, text], i) => h('label', { class: 'check' },
          h('input', { type: 'checkbox', name: `class-${i}`, ...(settings.hard_block_classes.includes(value) ? { checked: '' } : {}) }), text))),
      group('precedence', 'Rule precedence', admin, adminOnly,
        h('p', {}, 'When rules disagree, the first criterion that tells them apart decides. List each criterion once.'),
        ...ordinals.map((ordinal, i) => h('label', {}, ordinal, h('select', { name: `precedence-${i}` },
          ...options(criteria, settings.precedence[i] ?? ''))))),
      group('failure-mode', 'Failure mode', admin, adminOnly,
        h('p', {}, 'What Decant does when advisory data is missing or older than its maximum age.'),
        ...rows.failure.map((key, i) => h('label', {}, ecosystem(key), h('select', { name: `failure-${i}` },
          ...options(i ? [['', 'Use default'], ...modes] : modes, settings.failure_mode[key] ?? ''))))),
      group('max-age', 'Maximum advisory data age', admin, adminOnly,
        h('p', {}, 'A Go duration, such as 24h or 168h0m0s. Leave an ecosystem empty to use the default.'),
        ...rows.ages.map((key, i) => h('label', {}, ecosystem(key), h('input', {
          name: `age-${i}`, autocomplete: 'off', spellcheck: 'false', value: settings.max_data_age[key] ?? '',
          ...(i ? { placeholder: 'Use default' } : { required: '' }),
        })))),
      ...(thresholds ? [h('div', { class: 'stack save' },
        h('button', { class: 'primary', id: 'save-settings' }, 'Save settings'),
        h('small', {}, 'Saving replaces the settings as a whole. If the policy changed since you loaded this page, nothing is saved and you are asked to reload.'))]
        : [h('p', { class: 'note' }, 'Your role reads these settings. A Policy admin changes thresholds, and an administrator the rest.')])))
}

export function settingsFrom(settings: Settings, rows: Rows, { enabled, read }: SettingsForm): Settings {
  const out: Settings = structuredClone(settings)
  const text = (name: string) => {
    const value = read(name)
    return typeof value === 'string' ? value.trim() : ''
  }
  if (enabled.has('thresholds')) {
    out.thresholds = {}
    rows.thresholds.forEach((key, i) => {
      if (i && read(`own-${i}`) !== true) return
      const t: Thresholds = {}
      if (text(`block-${i}`)) t.block_at = text(`block-${i}`)
      if (text(`warn-${i}`)) t.warn_at = text(`warn-${i}`)
      if (text(`unrated-${i}`)) t.unrated_as = text(`unrated-${i}`)
      out.thresholds[key] = t
    })
  }
  if (enabled.has('hard-block')) out.hard_block_classes = classes.filter((_, i) => read(`class-${i}`) === true).map(([value]) => value)
  if (enabled.has('precedence')) out.precedence = ordinals.map((_, i) => text(`precedence-${i}`))
  if (enabled.has('failure-mode')) {
    out.failure_mode = {}
    rows.failure.forEach((key, i) => { if (text(`failure-${i}`)) out.failure_mode[key] = text(`failure-${i}`) })
  }
  if (enabled.has('max-age')) {
    out.max_data_age = {}
    rows.ages.forEach((key, i) => { if (text(`age-${i}`)) out.max_data_age[key] = text(`age-${i}`) })
  }
  if (enabled.has('report-only')) {
    rows.repos.forEach((repo, i) => {
      if (read(`report-${i}`) === true) out.report_only[repo] = true
      else if (repo in out.report_only) out.report_only[repo] = false
    })
  }
  return out
}

export function saved(): El {
  return h('p', { class: 'saved', role: 'status' }, 'Settings saved. They apply to the next request.')
}

export function saveFailure(error: unknown, message: string): El {
  if (error instanceof ApiError && error.status === 409) {
    return h('div', { class: 'error stack', role: 'alert' },
      h('p', {}, 'The policy changed after you loaded these settings, so nothing was saved. Reload them, then make your change again.'),
      h('small', {}, message),
      h('button', { type: 'button', 'data-reload': '' }, 'Reload settings'))
  }
  return h('p', { class: 'error', role: 'alert' }, message)
}
