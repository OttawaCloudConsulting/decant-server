// SPDX-License-Identifier: AGPL-3.0-or-later

import type { Account } from './api.ts'
import { type AuditEvent, type Explanation, type Facts, type Repositories, ecosystemNames, liveDecision, scanStatus, stored } from './decisions.ts'
import { bugReportLink, decisionText } from './bug-report.ts'
import { chartReviewable, requestForm } from './exceptions.ts'
import { requestLink } from './navigation.ts'
import { addRuleButton, eventDraft, mayAddRule, packageDraft } from './rule-draft.ts'
import { lookupForm } from './shell.ts'
import { h, type El } from './tree.ts'

export function requestLookup(): El {
  return h('section', { class: 'stack' },
    h('h1', {}, 'Request lookup'),
    h('div', { class: 'split' },
      h('aside', { class: 'panel stack' },
        h('h2', {}, 'Inspect a request'),
        h('div', { class: 'stack inspect' }, lookupForm('inspect', 'inspect-help'),
          h('small', { id: 'inspect-help' }, 'Find the request ID in the ', h('strong', {}, 'Request'), ' column of ',
            h('a', { href: '/audit', 'data-route': '' }, 'Audit trail'),
            '. Select the ID there to open the request directly. Your package client may also show it in an error message.')),
        h('form', { id: 'search', class: 'stack' },
          h('h2', {}, 'Find my recent refusals'),
          h('label', {}, 'Ecosystem', h('select', { name: 'ecosystem' },
            ...Object.entries(ecosystemNames).map(([value, name]) => h('option', { value }, name)))),
          h('label', {}, 'Package', h('input', { name: 'package', required: '' })),
          h('button', {}, 'Find refusals')),
        h('div', { id: 'results', class: 'stack' }),
        h('details', { id: 'manual' }, h('summary', {}, 'Look up a package version'), h('div', { id: 'package-form' }))),
      h('div', { id: 'detail', class: 'stack', 'aria-live': 'polite' },
        h('p', { class: 'panel' }, 'Enter the request ID from your package client, or search by package if the client omitted it.'))))
}

export function packageForm(config: Repositories): El {
  return h('form', { id: 'explain', class: 'stack' },
    h('label', {}, 'Repository', h('select', { name: 'repository', required: '' },
      ...config.repositories.filter(r => r.ecosystem !== 'helm').map(r => h('option', { value: r.id }, r.id)))),
    h('label', {}, 'Package name', h('input', { name: 'package', required: '' })),
    h('label', {}, 'Version', h('input', { name: 'version', required: '' })),
    ...(config.repositories.some(r => r.ecosystem === 'oci')
      ? [h('small', {}, 'For a Docker image, enter its full sha256 digest in Version.')] : []),
    ...(config.repositories.some(r => r.ecosystem === 'helm')
      ? [h('small', {}, 'For Helm, use a request ID to see the images resolved at pull time.')] : []),
    h('button', {}, 'Explain decision'))
}

export function refusals(events: AuditEvent[]) {
  return events.flatMap(event => {
    const refused = event.kind === 'artifact_refused' || (event.kind === 'metadata_filtered' && (event.detail?.withheld ?? 0) > 0)
    const href = refused && event.request_id && requestLink(event.request_id)
    return href ? [{ event, href }] : []
  })
}

export function refusalList(events: AuditEvent[], more: boolean): El {
  const hits = refusals(events)
  return h('section', { class: 'stack' },
    h('small', {}, hits.length + ' refusals in the last ' + events.length + ' matching events.'),
    ...hits.map(({ event: e, href }) => h('a', { href, 'data-route': '', class: 'result' },
      h('strong', {}, e.package?.name ?? '', ' ', e.version ?? 'metadata'), h('small', {}, e.at))),
    ...(more ? [h('p', {}, 'More events are available in the audit trail.')] : []))
}

export function notFound(desktop = false): El {
  return h('section', { class: 'panel stack' }, h('h2', {}, 'Request not found'),
    h('p', {}, desktop ? 'Check the request ID from the package client on this computer.' : 'This request may not exist, or it may belong to another person, an anonymous client or a service account. A Security analyst can look up requests for other consumers.'))
}

export function recordedVersions(event: AuditEvent): { version: string; facts: Facts }[] {
  if (event.version && event.decision) return [{ version: event.version, facts: event.decision }]
  return (event.detail?.groups ?? []).flatMap(group =>
    group.versions.map(version => ({ version, facts: group.facts })))
}

function registryDetail(event: AuditEvent, imageScanningDisabled: boolean): El[] {
  const eco = event.package?.ecosystem
  if (eco !== 'oci' && eco !== 'helm') return []
  const detail = event.detail
  const digest = detail?.digest ?? (eco === 'oci' ? event.version : undefined)
  return [
    ...(detail?.reference ? [h('p', {}, 'Requested ', h('code', {}, detail.reference))] : []),
    ...(digest ? [h('p', {}, 'Resolved digest ', h('code', {}, digest))] : []),
    ...(detail?.data ? [scanStatus(eco, detail.data, imageScanningDisabled, 'recorded')] : []),
    ...(detail?.blocked_by ? [h('p', { class: 'warning' }, eco === 'helm' ? 'Blocked by image ' : 'Blocked by platform manifest ', h('code', {}, detail.blocked_by))] : []),
    ...(detail?.images?.length ? [h('h3', {}, 'Referenced images'),
      ...detail.images.map(image => h('code', {}, image))] : []),
    ...(detail?.missing?.length ? [h('p', { class: 'warning' }, 'Unresolved references',
      ...detail.missing.map(ref => h('span', {}, ' ', h('code', {}, ref))))] : []),
    ...(eco === 'helm' ? [h('small', {}, 'Template logic and values supplied at install time can change which images a chart uses.')] : []),
  ]
}

export function chartRefusal(me: Account, event: AuditEvent): string | undefined {
  if (event.package?.ecosystem === 'helm' && event.kind === 'artifact_refused' && event.consumer?.kind === 2 &&
      event.consumer.id === me.name && event.decision?.enforced && event.decision.effect === 3 &&
      event.decision.basis !== 1 && event.detail?.coverage_digest && !event.detail.blob) return event.request_id
  return undefined
}

export function requiresPull(event: AuditEvent): boolean {
  return event.package?.ecosystem === 'helm' || !!event.detail?.platforms || event.kind === 'blob_denied'
}

export function requestRule(me: Account, event: AuditEvent, selected = 0): El[] {
  const draft = mayAddRule(me) ? eventDraft(event, recordedVersions(event)[selected]?.version) : undefined
  return draft ? [addRuleButton(draft)] : []
}

export function requestDetail(me: Account, event: AuditEvent, explanation?: Explanation, selected = 0, imageScanningDisabled = false): El {
  const versions = recordedVersions(event)
  const item = versions[selected]
  // A refusal by name alone records no version, because decant did not ask upstream which exist.
  const byName = event.kind === 'artifact_refused' && !event.version
  const facts = byName ? event.decision : item?.facts
  const repo = event.repository
  const requestID = chartRefusal(me, event)
  const oversized = facts?.reason === 'artifact_too_large'
  const canAsk = !oversized && (event.package?.ecosystem !== 'helm' || requestID && explanation && chartReviewable(explanation, requestID))
  const decision = explanation?.decisions.find(d => d.version === item?.version)
  const changed = facts && explanation && ((facts.policy_gen ?? 0) !== explanation.policy_generation ||
    (facts.findings_gen ?? 0) !== explanation.findings_generation)
  return h('section', { class: 'stack' },
    h('section', { class: 'panel stack' },
      h('h2', {}, event.package?.name ?? event.kind, event.package?.ecosystem === 'oci' ? '' : ' ' + (item?.version ?? '')),
      h('code', {}, event.request_id ? 'Request ID ' + event.request_id : ''),
      h('p', {}, event.kind, ' · ', event.at, ' · ', event.consumer?.id ?? 'anonymous', ' · ', repo ?? ''),
      ...(event.kind === 'metadata_filtered' ? [
        h('p', {}, String(event.detail?.withheld ?? 0), ' versions withheld, ', String(event.detail?.passed_through ?? 0), ' passed through.'),
        h('label', {}, 'Recorded version', h('select', { id: 'version' }, ...versions.map(({ version, facts: f }, i) =>
          h('option', { value: String(i), ...(i === selected ? { selected: '' } : {}) },
            version, f.effect === 3 && f.enforced ? ' (withheld)' : ' (passed through)'))))] : []),
      ...requestRule(me, event, selected)),
    ...(changed ? [h('p', { class: 'warning' }, 'The policy or advisories changed since this request.')] : []),
    h('div', { class: 'compare' },
      h('section', { class: 'panel stack' }, h('h2', {}, 'At request time'),
        facts ? stored(facts, event) : h('p', {}, 'No stored decision.'),
        ...(byName ? [h('p', {}, 'A rule blocks every version, so Decant did not ask upstream for this package. ', ...(event.package?.ecosystem === 'helm'
          ? ['To use one version, ask a Policy admin to allow it.']
          : ['To check one version or request an exception, go to ', h('a', { href: '/requests', 'data-route': '' }, 'Request lookup'), ' and select Look up a package version.']))] : []),
        ...registryDetail(event, imageScanningDisabled)),
      h('section', { class: 'panel stack' }, h('h2', {}, oversized ? 'Current policy' : 'Current decision'),
        ...(requestID ? [h('small', {}, 'Chart policy for the images resolved by this pull. A new pull may resolve different images.')] : []),
        decision && explanation ? liveDecision(decision, explanation.rules, explanation.package.ecosystem, imageScanningDisabled) :
          h('p', {}, !oversized && requiresPull(event) ? 'Repeat the pull to check the current references and policy.' : 'Current decision unavailable.'))),
    ...(me.bug_reports ? [h('p', { id: 'report-decision' }, 'Does this decision look wrong? ', bugReportLink('Report a bug', decisionText(facts, event.detail?.data, decision)))] : []),
    ...(canAsk && repo && item && event.package ? requestForm(me, repo, event.package.name, item.version, requestID) : []))
}

export function explained(me: Account, repo: string, explanation: Explanation, imageScanningDisabled = false): El {
  return h('section', { class: 'stack' }, ...explanation.decisions.flatMap(d => [
    h('section', { class: 'panel stack' },
      h('h2', {}, explanation.package.name, ' ', d.version),
      liveDecision(d, explanation.rules, explanation.package.ecosystem, imageScanningDisabled),
      ...(mayAddRule(me) ? [addRuleButton(packageDraft(repo, explanation.package, d.version, d.digest))] : [])),
    ...requestForm(me, repo, explanation.package.name, d.version),
  ]))
}
