// SPDX-License-Identifier: AGPL-3.0-or-later

import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { browserName, decisionText, detailsText, issueURL } from './bug-report.ts'

test('edited details arrive intact, and no character that the desktop opener refuses is left', () => {
  const details = { edition: 'Server', version: '1.2.3', environment: "OS: Linux (é) ! ~ * ' 雪\nbrowser: <x> $y [z]; `q`" }
  const { url, short } = issueURL(details)
  assert.equal(short, false)
  assert.doesNotMatch(url, /[;|`$\\<>*{}[\]()~!'\s]/)
  const query = new URL(url).searchParams
  for (const [field, value] of Object.entries(details)) assert.equal(query.get(field), value)
  assert.equal(query.has('decision'), false)
})

test('details over the budget stay out of the link', () => {
  const details = { edition: 'Server', version: '1.2.3', environment: 'x\n'.repeat(900) }
  const { url, short } = issueURL(details)
  assert.ok(short && url.length <= 2048)
  assert.equal(new URL(url).searchParams.get('version'), '1.2.3')
  assert.equal(new URL(url).searchParams.has('environment'), false)
  assert.ok(detailsText(details).includes(details.environment))
  assert.ok(issueURL({ edition: 'y'.repeat(3000) }).url.length <= 2048)
})

test('a decision keeps report-only and leaves out every identifier', () => {
  const recorded = { effect: 3, basis: 2, reason: 'rule_block', rule: 'SECRET-rule', enforced: false, finding_ids: ['SECRET-id'] }
  const current = { version: 'SECRET-1', effect: 'allow', basis: 'hard_block', reason: 'no_findings', data: 'complete', rule: 'SECRET-rule', enforced: true, withhold: false, findings: [], matched: [] }
  assert.equal(decisionText(recorded, undefined, current),
    'Recorded: block, rule, rule_block, report-only\nCurrent: allow, hard block, no_findings, enforced, data complete')
  assert.equal(decisionText({ effect: 3, reason: 'image_details_withheld', enforced: true }), 'Recorded: block, image_details_withheld, enforced')
})

test('the issue form has every field that the link fills', () => {
  const form = readFileSync(new URL('../../.github/ISSUE_TEMPLATE/bug.yml', import.meta.url), 'utf8')
  const filled = new URL(issueURL({ edition: 'a', version: 'a', environment: 'a', decision: 'a' }).url).searchParams
  for (const field of filled.keys()) if (field !== 'template') assert.match(form, new RegExp('^    id: ' + field + '$', 'm'))
})

test('a browser is named with its version', () => {
  for (const [agent, name] of [
    ['Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36 Edg/143.0.0.0', 'Edge 143.0.0.0'],
    ['Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36', 'Chrome 143.0.0.0'],
    ['Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.1 Safari/605.1.15', 'Safari 26.1'],
    ['Mozilla/5.0 (X11; Linux x86_64; rv:147.0) Gecko/20100101 Firefox/147.0', 'Firefox 147.0'],
  ]) assert.equal(browserName(agent!), name)
})
