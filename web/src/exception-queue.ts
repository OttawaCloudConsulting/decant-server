// SPDX-License-Identifier: AGPL-3.0-or-later

import { goDurationSeconds } from './duration.ts'
import type { Account } from './api.ts'
import { findingView, type Decision, type Explanation } from './decisions.ts'
import { chartScope, duration, refusalLink, stateFilter, type Exception } from './exceptions.ts'
import { utcTime } from './audit-trail.ts'
import { banner } from './shell.ts'
import { h, type Child, type El } from './tree.ts'

export type Queued = Exception & { decided_at?: string; revoked_by?: string; revoked_at?: string; rule?: string }
export type Action = 'approve' | 'deny' | 'revoke'

type Tone = 'ok' | 'warn' | 'bad' | 'quiet'
const tones: Record<string, Tone> = {
  requested: 'warn', approved: 'ok', denied: 'bad', revoked: 'quiet', expired: 'quiet',
  allow: 'ok', warn: 'warn', block: 'bad', won: 'ok', lost: 'quiet', overridden: 'bad',
}
function chip(word: string): El {
  return h('span', { class: 'chip ' + (Object.hasOwn(tones, word) ? tones[word] : 'quiet') }, word.replaceAll('_', ' '))
}

function count(n: number, unit: string): string {
  return n + ' ' + unit + (n === 1 ? '' : 's')
}

export function lifetime(value: string): string {
  const total = goDurationSeconds(value)
  if (!total) return value
  if (total % 86400 === 0) return count(total / 86400, 'day')
  const parts: [number, string][] = [[Math.floor(total / 3600), 'hour'], [Math.floor(total % 3600 / 60), 'minute'],
    [Math.round(total % 60 * 1000) / 1000, 'second']]
  return parts.filter(([n]) => n > 0).map(([n, unit]) => count(n, unit)).join(' ')
}

export function queueHref(state: string, id?: string): string {
  return '/exceptions?' + new URLSearchParams(id ? { state, id } : { state })
}

export function queueItems(items: Queued[], state: string, selected: number): El {
  if (!items.length) return h('p', {}, state ? 'No ' + state + ' requests.' : 'No exception requests yet.')
  return h('ul', { class: 'queue-list' }, ...items.map((x, i) => h('li', {},
    h('a', { href: queueHref(state, x.id), 'data-index': String(i), 'aria-current': String(i === selected) },
      h('span', { class: 'line' }, chip(x.state), h('small', {}, lifetime(x.expires_in))),
      h('strong', { class: 'ref' }, x.package, '@', x.versions.join(', ')),
      h('span', { class: 'clamp' }, x.reason),
      h('small', { class: 'ref' }, x.requester, ' · ', x.repository)))))
}

export function queuePage(items: Queued[], state: string): El {
  return h('div', { class: 'split queue' },
    h('aside', { class: 'panel stack' },
      h('div', { class: 'line spread' }, h('h2', {}, 'Requests'), h('small', {}, count(items.length, 'request'))),
      stateFilter(state),
      h('div', { id: 'queue-items' }, queueItems(items, state, -1))),
    h('div', { id: 'exception-detail', class: 'stack' },
      h('p', { class: 'panel' }, 'Select a request to see its decision trace and decide it.')))
}

function fact(term: string, ...value: Child[]): El[] {
  return [h('div', {}, h('dt', {}, term), h('dd', {}, ...value))]
}

export function requestPane(me: Account, x: Queued, done = ''): El {
  const own = x.requester === me.name
  const asked = goDurationSeconds(x.expires_in)
  const controls: El[] = []
  if (x.state === 'requested') {
    controls.push(
      h('label', {}, 'Shorten to hours (optional)', h('input', { name: 'hours', type: 'number', step: 'any',
        ...(asked ? { max: String(asked / 3600), placeholder: String(asked / 3600) } : {}), inputmode: 'decimal' })),
      h('div', { class: 'line' },
        h('button', { class: 'primary', value: 'approve', ...(own || x.request_id ? { disabled: '' } : {}) }, 'Approve'),
        h('button', { class: 'danger', value: 'deny', formnovalidate: '', ...(own ? { disabled: '' } : {}) }, 'Deny')))
  } else if (x.state === 'approved' || x.state === 'expired') {
    controls.push(h('div', { class: 'line' }, h('button', { class: 'danger', value: 'revoke' }, 'Revoke')))
  }
  const canDecide = me.permissions.includes('decide_exception') && controls.length > 0
  return h('div', { class: 'request' },
    h('article', { class: 'panel stack summary' },
      h('div', { class: 'line' }, chip(x.state), h('code', {}, x.ecosystem, ' / ', x.repository)),
      h('h2', { id: 'request-title', class: 'ref', tabindex: '-1' }, x.package, '@', x.versions.join(', ')),
      h('dl', { class: 'facts' },
        ...fact('Requester', h('span', { class: 'ref' }, x.requester)),
        ...fact('Requested', utcTime(x.requested_at)),
        ...fact('Lifetime asked', lifetime(x.expires_in)),
        ...(x.expires_at ? fact(x.state === 'expired' ? 'Expired' : 'Expires', utcTime(x.expires_at)) : [])),
      h('div', { class: 'quote' }, h('small', {}, 'Requester’s reason'), h('p', {}, x.reason)),
      ...(x.decided_by ? [h('p', {}, x.state === 'denied' ? 'Denied by ' : 'Approved by ', x.decided_by,
        x.decision_reason ? ': ' + x.decision_reason : '')] : []),
      ...(x.revoked_by || x.revoke_reason ? [h('p', {}, 'Revoked by ', x.revoked_by ?? 'unknown',
        x.revoke_reason ? ': ' + x.revoke_reason : '')] : [])),
    h('section', { id: 'trace', class: 'panel stack', 'aria-labelledby': 'trace-title' },
      h('h3', { id: 'trace-title' }, 'Decision trace for ', h('span', { class: 'ref' }, x.requester)),
      ...(x.request_id ? [refusalLink(x.request_id), chartScope(x.requester)] : []),
      h('div', { id: 'trace-body' }, h('p', {}, 'Loading decision trace…'))),
    ...(canDecide ? [h('form', { id: 'decide', class: 'panel stack' },
      h('h3', {}, 'Decide exception'),
      ...(own && x.state === 'requested' ? [h('p', { class: 'warning' },
        'You asked for this exception. Nobody may decide their own request, so Approve and Deny are off.')] : []),
      h('label', {}, x.state === 'requested' ? 'Reason (required to deny)' : 'Reason (optional)',
        h('textarea', { name: 'reason', rows: '2' })),
      ...controls,
      h('div', { role: 'status' }))] : []),
    ...(done ? [h('p', { role: 'status' }, done)] : []))
}

function decisionTrace(d: Decision, rules: Record<string, string>, many: boolean): El[] {
  const reason = (rule?: string) => rule && Object.hasOwn(rules, rule) ? [h('p', {}, rules[rule] ?? '')] : []
  const [first, second, ...rest] = d.findings
  return [
    ...(many ? [h('h4', { class: 'ref' }, d.version)] : []),
    h('div', { class: 'line' }, chip(d.effect), h('span', { class: 'chip quiet' }, 'basis ', d.basis.replaceAll('_', ' ')),
      h('span', { class: 'chip quiet' }, d.reason), h('span', { class: 'chip quiet' }, 'data ', d.data),
      ...(d.enforced ? [] : [h('span', { class: 'chip warn' }, 'report only')])),
    ...(d.rule ? [h('p', {}, 'Deciding rule ', h('code', {}, d.rule))] : []),
    ...reason(d.rule),
    d.matched.length ? h('ol', { class: 'matched', 'aria-label': 'Matched rules' }, ...d.matched.map(m => h('li', {},
      h('div', { class: 'line' }, chip(m.outcome), chip(m.action), h('code', {}, m.rule),
        ...(m.lost_on ? [h('small', {}, 'lost on ', m.lost_on.replaceAll('_', ' '))] : [])),
      ...(m.rule === d.rule ? [] : reason(m.rule))))) : h('p', {}, 'No rule matched.'),
    ...[first, second].filter(f => f !== undefined).map(findingView),
    ...(rest.length ? [h('details', {}, h('summary', {}, count(rest.length, 'more finding')), ...rest.map(findingView))] : []),
    ...(d.findings.length ? [] : [h('p', {}, 'No findings.')]),
  ]
}

export function traceView(trace: Explanation | Error): El {
  if (trace instanceof Error) return banner(trace.message)
  const pull = trace.recorded
  return h('div', { class: 'stack' },
    ...(pull ? [
      h('small', {}, 'Refused ', utcTime(pull.at), ' · ', pull.decision?.reason ?? ''),
      ...(pull.detail?.images ?? []).map(image => h('code', {}, image)),
      h('h4', {}, 'Current chart decision for this pull'),
      ...(trace.decisions[0]?.data !== 'complete' ? [h('p', { class: 'warning' },
        'Approval requires complete image scans. If coverage is missing, ask the requester to pull again and submit a new request.')] : []),
    ] : []),
    ...trace.decisions.flatMap(d => decisionTrace(d, trace.rules, trace.decisions.length > 1)))
}

export function decisionBody(action: Action, reason: string, hours: string): Record<string, string> {
  if (action === 'deny' && !reason) throw new Error('Give a reason to deny this request.')
  return {
    ...(reason ? { reason } : {}),
    ...(action === 'approve' && hours ? { expires_in: duration(hours, 'hours') } : {}),
  }
}

export function isAction(value: string | null | undefined): value is Action {
  return value === 'approve' || value === 'deny' || value === 'revoke'
}
