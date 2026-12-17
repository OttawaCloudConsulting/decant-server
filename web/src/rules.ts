// SPDX-License-Identifier: AGPL-3.0-or-later

import { ApiError, type Account } from './api.ts'
import type { Repositories } from './decisions.ts'
import { h, type Child, type El } from './tree.ts'

export interface Range { introduced?: string; fixed?: string; last_affected?: string }
export interface Rule {
  id?: string
  target: {
    ecosystem?: string; repository?: string
    name: { kind: string; value?: string }
    versions: { all?: boolean; exact?: string[]; ranges?: Range[] }
  }
  scope: { kind: string; id?: string }
  action: string
  reason?: string; author?: string; origin?: string; created?: string; expires?: string
}
export interface RuleList { generation: number; rules: Rule[] }
export type Proposal = { add: Rule } | { delete: string }

interface Verdict { effect: string; enforced: boolean; reason: string; rule?: string }
export interface Change {
  consumer: { id: string; kind: number; credential?: string; groups?: string[] }
  repository: string; package: { ecosystem: string; name: string }; version: string
  before: Verdict; after: Verdict
}
export interface DryRun {
  add?: Rule; delete?: Rule; generation: number; since: string; complete: boolean
  coverage: { decided: number; total: number }; versions: number
  changed: { before: string; after: string; versions: number }[]
  changes: Change[]; skipped: { entry: string; reason: string }[]
}

const actions: Record<string, string> = { allow: 'Allow', block: 'Block', block_hard: 'Hard block' }
const scopes: Record<string, string> = {
  everyone: 'Everyone', anonymous: 'Anonymous consumers', group: 'Group', consumer: 'Consumer', credential: 'Credential',
}
const kinds = ['', 'service', 'person', 'anonymous']

export function when(iso: string): string {
  return iso.replace(/\.\d+Z$/, 'Z').replace('T', ' ')
}

export function can(me: Account, permission: string): boolean {
  return me.permissions.includes(permission)
}

export function mayWrite(me: Account, rule: Rule): boolean {
  return can(me, 'write_policy') && (rule.action !== 'block_hard' || can(me, 'administer'))
}

export function exceptionOf(rule: Rule): string | null {
  return rule.origin?.startsWith('exception:') ? rule.origin.slice('exception:'.length) : null
}

function versionsText(v: Rule['target']['versions']): string {
  if (v.all) return 'all versions'
  const parts = [...(v.exact ?? [])]
  for (const r of v.ranges ?? []) {
    parts.push([r.introduced && '≥ ' + r.introduced, r.fixed && '< ' + r.fixed, r.last_affected && '≤ ' + r.last_affected]
      .filter(Boolean).join(', '))
  }
  return (parts.length === 1 && !v.ranges?.length ? 'version ' : 'versions ') + parts.join('; ')
}

export function targetView(t: Rule['target']): El {
  const name = t.name.kind === 'any' ? 'Any package' : t.name.value ?? ''
  const where = t.repository ?? (t.ecosystem ? 'all ' + t.ecosystem + ' repositories' : 'all repositories')
  return h('div', { class: 'stack tight' },
    h('strong', {}, h('code', {}, name), t.name.kind === 'prefix' ? ' (prefix)' : ''),
    h('small', {}, versionsText(t.versions), ' · ', where))
}

export function scopeText(s: Rule['scope']): string {
  return (scopes[s.kind] ?? s.kind) + (s.id ? ' ' + s.id : '')
}

function actionBadge(action: string): El {
  return h('strong', { class: 'action ' + (action in actions ? action : 'unknown') }, actions[action] ?? action)
}

function rowControl(me: Account, rule: Rule, index: number): Child[] {
  const exception = exceptionOf(rule)
  const label = mayWrite(me, rule) ? 'Delete…' : 'Dry-run removal'
  const button = { type: 'button', 'data-delete': String(index) }
  if (exception === null) return [h('button', button, label)]
  return [h('button', { ...button, disabled: '' }, label),
    h('small', {}, 'Managed in the ',
      can(me, 'decide_exception') ? h('a', { href: '/exceptions', 'data-route': '' }, 'Exception queue') : 'Exception queue')]
}

export function ruleTable(me: Account, rules: Rule[]): El {
  if (!rules.length) return h('p', { class: 'panel' }, 'No rules yet. Versions are decided by the hard-block classes and the severity thresholds.')
  return h('div', { class: 'table-wrap' }, h('table', { class: 'rules' },
    h('caption', {}, rules.length === 1 ? '1 rule' : rules.length + ' rules'),
    h('thead', {}, h('tr', {}, ...['Target', 'Applies to', 'Action', 'Reason', 'Origin', 'Expires', 'Change'].map(c => h('th', { scope: 'col' }, c)))),
    h('tbody', {}, ...rules.map((rule, i) => {
      const exception = exceptionOf(rule)
      return h('tr', exception === null ? {} : { class: 'managed' },
        h('td', {}, targetView(rule.target)),
        h('td', {}, scopeText(rule.scope)),
        h('td', {}, actionBadge(rule.action)),
        h('td', {}, rule.reason ?? ''),
        h('td', {}, exception === null ? rule.origin ?? '' : 'Exception ' + exception,
          ...(rule.author ? [h('small', {}, 'by ', rule.author, rule.created ? ', ' + rule.created.slice(0, 10) : '')] : []),
          ...(rule.id ? [h('small', {}, 'Rule ', h('code', {}, rule.id))] : [])),
        h('td', {}, rule.expires ? when(rule.expires) : 'Never'),
        h('td', {}, ...rowControl(me, rule, i)))
    }))))
}

function select(name: string, label: string, options: [string, string][], selected = ''): El {
  return h('label', {}, label, h('select', { name },
    ...options.map(([value, text]) => h('option', { value, ...(value === selected ? { selected: '' } : {}) }, text))))
}

function input(name: string, label: string, attrs: Record<string, string> = {}): El {
  return h('label', {}, label, h('input', { name, autocomplete: 'off', ...attrs }))
}

export function ruleForm(me: Account, config: Repositories): El {
  const ecosystems = [...new Set(config.repositories.map(r => r.ecosystem))].sort()
  return h('form', { id: 'rule-form', class: 'stack', 'data-mode': 'add' },
    h('h2', {}, 'Propose a rule'),
    h('fieldset', { class: 'stack' }, h('legend', {}, 'Target'),
      h('div', { class: 'line' },
        select('ecosystem', 'Ecosystem', [['', 'Any ecosystem'], ...ecosystems.map(e => [e, e] as [string, string])]),
        select('repository', 'Repository', [['', 'Any repository'], ...config.repositories.map(r => [r.id, r.id] as [string, string])])),
      h('div', { class: 'line' },
        select('name_kind', 'Package match', [['exact', 'Exact name'], ['prefix', 'Name prefix'], ['any', 'Any package']]),
        input('name', 'Package name', { spellcheck: 'false' })),
      h('div', { class: 'line' },
        select('versions', 'Versions', [['all', 'All versions'], ['exact', 'Exact versions'], ['range', 'Version range']]),
        input('exact', 'Exact versions', { placeholder: '1.2.3, 1.2.4', spellcheck: 'false' })),
      ...(ecosystems.includes('oci') ? [h('small', {}, 'For OCI, choose all versions or exact sha256 digests. Image tags can change.')] : []),
      ...(ecosystems.includes('helm') ? [h('small', {}, 'For Helm, use chart versions such as 1.2.3.')] : []),
      h('div', { class: 'line' },
        input('introduced', 'Introduced', { placeholder: 'from (inclusive)', spellcheck: 'false' }),
        input('fixed', 'Fixed', { placeholder: 'up to (exclusive)', spellcheck: 'false' }))),
    me.desktop ? h('input', { type: 'hidden', name: 'scope', value: 'everyone' }) :
    h('div', { class: 'line' },
      select('scope', 'Applies to', Object.entries(scopes), 'everyone'),
      input('scope_id', 'Scope ID', { placeholder: 'group, account or token ID', spellcheck: 'false' })),
    select('action', 'Action', Object.entries(actions), 'block'),
    ...(can(me, 'administer') ? [] : [h('small', {}, 'Only an administrator commits a hard-block rule. Anyone here may dry-run one.')]),
    h('label', {}, 'Reason', h('textarea', { name: 'reason', rows: '2' })),
    input('expires', 'Expires', { type: 'datetime-local' }),
    h('button', { class: 'primary' }, 'Dry-run'))
}

export function deleteForm(rule: Rule): El {
  return h('form', { id: 'rule-form', class: 'stack', 'data-mode': 'delete' },
    h('h2', {}, 'Remove a rule'),
    targetView(rule.target),
    h('p', {}, actionBadge(rule.action), ' · ', scopeText(rule.scope)),
    ...(rule.reason ? [h('p', {}, rule.reason)] : []),
    h('div', { class: 'line' },
      h('button', { class: 'primary' }, 'Dry-run'),
      h('button', { type: 'button', id: 'new-rule' }, 'Propose a new rule instead')))
}

export function rulesView(me: Account, rules: Rule[], config: Repositories): El {
  return h('section', { class: 'policy stack' },
    h('div', { class: 'line' }, h('h1', {}, 'Rules'),
      h('button', { type: 'button', id: 'refresh-rules', class: 'refresh' }, 'Refresh')),
    h('p', { class: 'note' }, 'Rules decide a version after the hard-block classes and before the severity thresholds. ',
      'A dry-run shows what one change would do to the versions pulled in the last 30 days, and changes nothing.'),
    h('div', { id: 'rule-status', 'aria-live': 'polite' }),
    h('div', { id: 'rule-list' }, ruleTable(me, rules)),
    h('div', { class: 'split' },
      h('section', { id: 'proposal', class: 'panel' }, ruleForm(me, config)),
      h('div', { id: 'dry-run', class: 'stack', 'aria-live': 'polite' })))
}

export function ruleFrom(field: (name: string) => string): Rule {
  const target: Rule['target'] = { name: { kind: field('name_kind') }, versions: {} }
  if (field('ecosystem')) target.ecosystem = field('ecosystem')
  if (field('repository')) target.repository = field('repository')
  if (target.name.kind !== 'any') target.name.value = field('name')
  const mode = field('versions')
  if (target.ecosystem === 'oci' && mode === 'range') throw new Error('OCI images require all versions or exact sha256 digests.')
  if (mode === 'exact') target.versions.exact = field('exact').split(/[\s,]+/).filter(Boolean)
  else if (mode === 'range') {
    const range: Range = {}
    if (field('introduced')) range.introduced = field('introduced')
    if (field('fixed')) range.fixed = field('fixed')
    target.versions.ranges = [range]
  } else target.versions.all = true
  const rule: Rule = { target, scope: { kind: field('scope') }, action: field('action') }
  if (!['everyone', 'anonymous'].includes(rule.scope.kind)) rule.scope.id = field('scope_id')
  if (field('reason')) rule.reason = field('reason')
  if (field('expires')) {
    const at = new Date(field('expires'))
    if (Number.isNaN(at.getTime())) throw new Error('Enter a valid expiry time, or leave it empty.')
    rule.expires = at.toISOString()
  }
  return rule
}

function verdict(v: Verdict): Child[] {
  return [h('strong', { class: 'effect ' + (['allow', 'warn', 'block'].includes(v.effect) ? v.effect : 'unknown') }, v.effect),
    h('small', {}, v.reason.replaceAll('_', ' '), v.enforced ? '' : ' (report only)')]
}

function count(n: number, one: string, many: string): string {
  return n + ' ' + (n === 1 ? one : many)
}

function commit(me: Account, run: DryRun): Child[] {
  const rule = run.add ?? run.delete
  if (!rule || !can(me, 'write_policy')) return [h('p', {}, 'Your role previews rule changes. A Policy admin or an administrator makes them.')]
  const label = run.add ? 'Add rule' : 'Delete rule'
  if (mayWrite(me, rule)) return [h('button', { type: 'button', id: 'commit', class: 'primary' }, label)]
  return [h('button', { type: 'button', id: 'commit', class: 'primary', disabled: '' }, label),
    h('small', {}, 'Only an administrator adds or deletes a hard-block rule.')]
}

export function dryRunView(me: Account, run: DryRun): El {
  const changed = run.changed.reduce((sum, c) => sum + c.versions, 0)
  const since = when(run.since)
  return h('section', { class: 'panel stack dry-run' },
    h('h2', {}, run.add ? 'Dry-run: add this rule' : 'Dry-run: delete this rule'),
    h('p', {}, 'Compared with policy generation ', String(run.generation), ' over the traffic pulled since ', h('time', {}, since), '.'),
    ...(run.complete ? [] : [h('p', { class: 'warning', role: 'alert' },
      'Incomplete: the dry-run reached its deadline after deciding ', String(run.coverage.decided), ' of ',
      String(run.coverage.total), ' consumer-packages. The counts below cover only those, so the change may affect more.')]),
    h('p', {}, count(run.coverage.decided, 'consumer-package', 'consumer-packages'), ' of ', String(run.coverage.total),
      ' decided, with ', count(run.versions, 'version', 'versions'), '.'),
    h('table', { class: 'effects' },
      h('caption', {}, 'Effect before and after'),
      h('thead', {}, h('tr', {}, h('th', { scope: 'col' }, 'Before'), h('th', { scope: 'col' }, 'After'), h('th', { scope: 'col', class: 'count' }, 'Versions'))),
      h('tbody', {},
        ...run.changed.map(c => h('tr', {}, h('td', {}, c.before), h('td', {}, c.after), h('td', { class: 'count' }, String(c.versions)))),
        h('tr', {}, h('td', {}, 'Unchanged'), h('td', {}), h('td', { class: 'count' }, String(Math.max(0, run.versions - changed)))))),
    ...(changed ? [] : [h('p', {}, 'No pulled version would change effect.')]),
    ...(run.changes.length ? [h('div', { class: 'table-wrap' }, h('table', { class: 'changes' },
      h('caption', {}, run.changes.length < changed
        ? 'The first ' + run.changes.length + ' of ' + changed + ' changed versions'
        : count(changed, 'changed version', 'changed versions')),
      h('thead', {}, h('tr', {}, ...['Consumer', 'Repository', 'Package', 'Version', 'Before', 'After'].map(c => h('th', { scope: 'col' }, c)))),
      h('tbody', {}, ...run.changes.map(c => h('tr', {},
        h('td', {}, c.consumer.id, h('small', {}, kinds[c.consumer.kind] || 'consumer')),
        h('td', {}, c.repository),
        h('td', {}, h('code', {}, c.package.name)),
        h('td', {}, h('code', {}, c.version)),
        h('td', {}, ...verdict(c.before)),
        h('td', {}, ...verdict(c.after)))))))] : []),
    ...(run.skipped.length ? [h('details', {}, h('summary', {}, count(run.skipped.length, 'reason', 'reasons'), ' some traffic was not decided'),
      ...run.skipped.map(s => h('p', {}, h('code', {}, s.entry), ' ', s.reason)))] : []),
    h('div', { class: 'stack', id: 'commit-area' }, ...commit(me, run), h('div', { id: 'commit-status' })))
}

export function problem(error: unknown): string {
  if (!(error instanceof ApiError)) return error instanceof Error ? error.message : 'Request failed. Try again.'
  if (error.status === 404 && /^404 page not found$/i.test(error.message)) {
    return 'This Decant server has no such API route (HTTP 404). It may be older than this console.'
  }
  if (error.status === 405) return 'This Decant server does not accept that request (HTTP 405). It may be older than this console.'
  return error.message
}

export function dryRunFailure(error: unknown): El {
  const timedOut = error instanceof ApiError && error.status === 503
  return h('p', { class: 'error', role: 'alert' }, timedOut
    ? 'The dry-run timed out: ' + error.message + '. Nothing changed. Narrow the rule, or try again later.'
    : problem(error))
}
