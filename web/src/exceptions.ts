// SPDX-License-Identifier: AGPL-3.0-or-later

import { h, type El } from './tree.ts'
import type { Account } from './api.ts'
import type { Explanation } from './decisions.ts'
import { requestPath } from './navigation.ts'

export interface Exception {
  request_id?: string
  id: string; requester: string; repository: string; ecosystem: string; package: string
  versions: string[]; reason: string; expires_in: string; state: string; requested_at: string
  decision_reason?: string; expires_at?: string; decided_by?: string; revoke_reason?: string
}

export function duration(input: string, unit: string): string {
  const hours = Number(input) * (unit === 'days' ? 24 : unit === 'minutes' ? 1 / 60 : 1)
  if (!Number.isFinite(hours) || hours < 1 / 60 || hours > 2160) {
    throw new Error('Choose a duration from one minute to 90 days.')
  }
  return unit === 'minutes' ? Number(input) + 'm' : hours + 'h'
}

export function displayDuration(value: string): string {
  const match = /^(\d+)h0m0s$/.exec(value)
  if (!match) return value
  const hours = Number(match[1])
  const days = hours / 24
  return hours % 24 ? hours + (hours === 1 ? ' hour' : ' hours') : days + (days === 1 ? ' day' : ' days')
}

export function chartReviewable(answer: Explanation, requestID: string): boolean {
  const d = answer.decisions[0]
  return answer.recorded?.request_id === requestID && !!d?.withhold && d.data === 'complete' &&
    d.basis !== 'hard_block' && !d.findings.some(f => f.class === 'malware')
}

export function chartScope(requester: string): El {
  return h('p', {}, 'Approval applies only to ', h('strong', {}, requester), ' for this chart version. Every pull still checks each image.')
}

export function refusalLink(id: string): El {
  return h('a', { href: requestPath(id), 'data-route': '', class: 'ref' }, 'Helm refusal ', id)
}

export function requestForm(me: Account, repository: string, name: string, version: string, requestID?: string): El[] {
  if (!me.permissions.includes('request_exception')) return []
  return [h('form', { class: 'panel stack', id: 'exception', 'data-repo': repository, 'data-name': name, 'data-version': version,
    ...(requestID ? { 'data-request-id': requestID } : {}) },
    h('h2', {}, 'Request an exception'),
    h('p', {}, 'For ', me.name, ' on ', h('strong', {}, name, '@', version), ' in ', repository),
    ...(requestID ? [chartScope(me.name)] : []),
    h('div', { class: 'line' },
      h('label', {}, 'Duration', h('input', { type: 'number', step: 'any', name: 'duration', required: '', value: '24' })),
      h('label', {}, 'Unit', h('select', { name: 'unit' }, h('option', {}, 'hours'), h('option', {}, 'days'), h('option', {}, 'minutes')))),
    h('label', {}, 'Reason', h('textarea', { name: 'reason', rows: '2', required: '' })),
    h('div', { role: 'status' }),
    h('button', { class: 'primary' }, 'Request exception'))]
}

export function stateFilter(selected: string): El {
  return h('label', {}, 'State', h('select', { id: 'state' },
    ...['', 'requested', 'approved', 'denied', 'revoked', 'expired'].map(state =>
      h('option', { value: state, ...(state === selected ? { selected: '' } : {}) }, state || 'All states'))))
}

export function mine(items: Exception[], name: string, state: string): El {
  const own = items.filter(x => x.requester === name)
  return h('section', { class: 'stack' }, h('h1', {}, 'My exceptions'), stateFilter(state),
    ...own.map(x => h('article', { class: 'panel stack' },
      h('h2', {}, x.package, ' ', x.versions.join(', ')), h('strong', {}, x.state),
      h('small', {}, x.repository, ' · ', displayDuration(x.expires_in), ' · ', x.requested_at),
      ...(x.request_id ? [refusalLink(x.request_id)] : []),
      h('p', {}, x.reason),
      ...(x.decision_reason ? [h('p', {}, 'Decision by ', x.decided_by ?? '', ' — ', x.decision_reason)] : []),
      ...(x.revoke_reason ? [h('p', {}, 'Revoked — ', x.revoke_reason)] : []),
      ...(x.expires_at ? [h('p', {}, 'Expires ', x.expires_at)] : []))),
    ...(own.length ? [] : [h('p', {}, 'No requests match this filter.')]))
}
