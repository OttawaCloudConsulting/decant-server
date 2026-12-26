// SPDX-License-Identifier: AGPL-3.0-or-later

import { test } from 'node:test'
import assert from 'node:assert/strict'
import { directory, userChanges, userEditor } from './users.ts'
import { confirmedPassword } from './credentials.ts'
import { h, type Child, type El } from './tree.ts'
import { api, ApiError, returnPath, signInPath, type Account, type Options } from './api.ts'
import { navigation, openDesktopSettings, requestPath } from './navigation.ts'
import { banner, shell, signedOut } from './shell.ts'

function elements(child: Child): El[] {
  return typeof child === 'string' ? [] : [child, ...child.kids.flatMap(elements)]
}

function text(child: Child): string {
  return typeof child === 'string' ? child : child.kids.map(text).join(' ')
}

const options: Options = {
  bootstrap_open: false, local: 'all',
  providers: [{ id: 'dex1', available: true }, { id: 'dex2', available: false }],
}

test('public page exposes only feed status, sign-in options and reference links', () => {
  const page = signedOut(options, { status: 'ok', ecosystems: { npm: { state: 'complete', age: '3h' } } }, '/requests/a', null, false)
  const nodes = elements(page)
  assert.match(text(page), /npm complete 3h ago/)
  assert.doesNotMatch(text(page), /not set up|emergency|package|advisory ID/i)
  assert.equal(nodes.find(e => e.attrs.class === 'provider')?.attrs.href, '/api/v1/auth/dex1/start?next=%2Frequests%2Fa')
  assert.ok(nodes.some(e => e.tag === 'button' && 'disabled' in e.attrs && text(e).includes('dex2')))
  for (const label of ['OSV', 'NVD', 'CVE', 'Source code', 'GNU AGPL 3.0 licence', 'MIT licence', 'Apache 2.0 licence', 'CC BY 4.0 licence']) {
    assert.ok(nodes.some(e => e.tag === 'a' && text(e) === label && e.attrs.href?.startsWith('https://')))
  }
  const setup = signedOut({ ...options, bootstrap_open: true, local: 'break_glass_only' }, null, '/', null, true)
  assert.match(text(setup), /Create the first Admin/)
  assert.ok(!nodes.some(e => e.attrs.id === 'bootstrap'))
  const form = elements(setup).find(e => e.attrs.id === 'bootstrap')!
  assert.equal(form.attrs.method, 'post')
  const inputs = elements(form).filter(e => e.tag === 'input')
  assert.deepEqual(inputs.map(e => e.attrs.name), ['token', 'name', 'password', 'confirm'])
  assert.ok(inputs.every(e => 'required' in e.attrs && !('value' in e.attrs)))
  assert.equal(inputs[0]?.attrs.type, 'password')
  assert.equal(inputs[0]?.attrs.autocomplete, 'off')
  assert.match(text(setup), /emergency/)
  assert.match(text(setup), /status unavailable/)
})

test('provider failures use closed messages', () => {
  const messages = new Set()
  for (const code of ['unknown_state', 'expired_state', 'wrong_provider', 'provider_error', 'exchange_failed',
    'invalid_claims', 'name_taken', 'disabled', 'provider_unavailable', 'unknown_provider', 'rate_limited', 'internal_error']) {
    const alert = elements(signedOut(options, null, '/', code, false)).find(e => e.attrs.role === 'alert')
    assert.ok(alert)
    assert.notEqual(text(alert), code)
    messages.add(text(alert))
  }
  assert.equal(messages.size, 12)
  assert.doesNotMatch(text(signedOut(options, null, '/', 'PRIVATE_DETAIL', false)), /PRIVATE_DETAIL/)
})

const viewer = ['signed_in', 'read_dashboards']
const developer = [...viewer, 'explain_own', 'own_tokens', 'request_exception']
const analyst = [...developer, 'explain_any', 'decide_exception', 'read_policy']
const policy = [...analyst, 'write_policy']
const devRoutes = ['/', '/requests', '/exceptions/mine', '/pulled', '/check', '/tokens', '/audit', '/dashboards']
const securityRoutes = [...devRoutes, '/exceptions', '/rules', '/settings'].sort()

test('the desktop Settings command navigates once even if the key and menu both fire', () => {
  const me = { desktop: true, name: 'local', permissions: policy, roles: [], groups: [] }
  for (const from of ['/', '/pulled']) {
    const paths = [from]
    const navigate = (path: string) => paths.push(path)
    openDesktopSettings({ ...me, desktop: false }, from, navigate)
    openDesktopSettings({ ...me, permissions: viewer }, from, navigate)
    assert.deepEqual(paths, [from])
    openDesktopSettings(me, from, navigate)
    openDesktopSettings(me, paths.at(-1)!, navigate)
    assert.deepEqual(paths, [from, '/settings'])
  }
})

test('Home is current for each role with dashboard access', () => {
  const cases: [string, string[], string[]][] = [
    ['', ['signed_in'], []], ['viewer', viewer, ['/', '/dashboards']],
    ['developer', developer, devRoutes.sort()],
    ['security_analyst', [...analyst, 'read_users'], [...securityRoutes, '/users'].sort()],
    ['policy_admin', policy, securityRoutes],
    ['admin', [...policy, 'administer', 'read_users'], [...securityRoutes, '/users'].sort()],
  ]
  for (const [role, permissions, allowed] of cases) {
    const me: Account = { name: 'dev', roles: role ? [role] : [], groups: [], permissions }
    assert.deepEqual(navigation(me).map(r => r[0]).sort(), allowed)
    const tree = shell(me, '/', false, h('p'))
    assert.deepEqual(elements(tree).filter(e => e.attrs['aria-current'] === 'page').map(e => text(e).trim()), role ? ['Home'] : [])
    assert.equal(elements(tree).some(e => e.attrs.id === 'jump'), allowed.includes('/requests'))
  }
  assert.equal(requestPath(' req-demo '), '/requests/req-demo')
  assert.throws(() => requestPath('..'))
})

test('untrusted values stay text and cannot supply elements or handlers', () => {
  for (const value of ['left-pad<img src=x onerror=alert(1)>', '<script>window.__xss=1</script>', '"><svg onload=alert(1)>']) {
    const me = { name: value, permissions: developer, roles: [], groups: [] }
    for (const tree of [shell(me, '/', false, h('p')), banner(value),
      signedOut({ ...options, providers: [{ id: value, available: true }] }, null, '/', null, false)]) {
      assert.ok(text(tree).includes(value))
      for (const element of elements(tree)) {
        assert.notEqual(element.tag, 'script')
        if (element.tag === 'img') assert.equal(element.attrs.src, '/favicon.svg')
        if (element.tag === 'svg') {
          assert.equal(element.attrs.class, 'icon')
          assert.deepEqual(elements(element).map(e => e.tag), ['svg', 'path'])
        }
        for (const [key, attr] of Object.entries(element.attrs)) {
          assert.doesNotMatch(key, /^on/i)
          assert.ok(!attr.includes(value))
        }
      }
    }
  }
})

test('API errors keep the status, detail and retry time, and requests use session cookies', async t => {
  for (const [status, body, message] of [
    [404, '404 page not found\n', '404 page not found'],
    [405, 'Method Not Allowed', 'Method Not Allowed'],
    [401, '{"error":"Session expired"}', 'Session expired'],
    [429, '{"error":"Limit reached."}', 'Limit reached. Try again in 5 seconds.'],
  ] as const) {
    const mock = t.mock.method(globalThis, 'fetch', async (url: string, init: RequestInit) => {
      assert.equal(url, '/api/v1/requests/id')
      assert.equal(init.credentials, 'same-origin')
      assert.ok(!new Headers(init.headers).has('Authorization'))
      return new Response(body, { status, headers: {
        'Content-Type': body.startsWith('{') ? 'application/json' : 'text/plain', 'Retry-After': '5',
      } })
    })
    await assert.rejects(api('/requests/id'), e => e instanceof ApiError && e.status === status && e.message === message)
    mock.mock.restore()
  }
})

test('session expiry preserves the path and rejects external returns', () => {
  assert.equal(signInPath('/requests/req-demo'), '/sign-in?next=%2Frequests%2Freq-demo')
  assert.equal(returnPath('/exceptions?state=requested'), '/exceptions?state=requested')
  for (const bad of [null, '//evil', '/\\evil', 'https://evil', '/..//evil', '/\nevil', '/' + 'a'.repeat(512)]) {
    assert.equal(returnPath(bad), '/')
  }
})

test('only Admin sees user actions, edits send changed fields and passwords must match exactly', () => {
  const user = { name: 'sam', display_name: 'Sam', roles: ['admin'], break_glass: true, created_at: '2026-12-14' }
  const me = { name: 'alex', groups: [], roles: [], permissions: ['read_users'] }
  const readOnly = directory([user], me)
  assert.match(text(readOnly), /Break-glass Admin/)
  assert.ok(!elements(readOnly).some(e => ['button', 'form', 'input'].includes(e.tag)))
  me.permissions.push('administer')
  assert.equal(elements(directory([user], me)).filter(e => e.tag === 'button').length, 2)
  assert.ok(elements(userEditor(user)).every(e => e.attrs.type !== 'password'))
  const data = new FormData()
  data.set('display_name', user.display_name)
  data.set('role', 'admin')
  data.set('break_glass', 'on')
  assert.deepEqual(userChanges(data, user), {})
  data.delete('role')
  data.delete('break_glass')
  data.set('disabled', 'on')
  assert.deepEqual(userChanges(data, user), { roles: [], disabled: true, break_glass: false })
  data.set('password', ' a long password ')
  data.set('confirm', 'a long password')
  assert.throws(() => confirmedPassword(data), /do not match/)
  data.set('confirm', ' a long password ')
  assert.equal(confirmedPassword(data), ' a long password ')
})

test('desktop shell gives local administration without account controls', () => {
  const me: Account = { desktop: true, name: 'desktop', roles: ['admin'], groups: [],
    permissions: ['explain_own', 'explain_any', 'read_policy', 'write_policy', 'read_dashboards', 'administer'] }
  const tree = shell(me, '/', true, h('p'))
  assert.deepEqual(navigation(me).map(r => r[0]), ['/', '/requests', '/pulled', '/check', '/audit', '/dashboards', '/rules', '/settings'])
  assert.match(text(tree), /This computer Local admin/)
  assert.ok(!elements(tree).some(e => e.attrs.id === 'sign-out'))
  assert.ok(elements(tree).some(e => 'data-theme-toggle' in e.attrs && e.attrs['aria-pressed'] === 'true'))
})

test('signed-in and desktop shells show the copyright, no-warranty notice, source, licence and advisory credits', () => {
  const base = { roles: [], groups: [], permissions: ['signed_in'] }
  for (const me of [{ ...base, name: 'dev' }, { ...base, name: 'desktop', desktop: true }] as Account[]) {
    const legal = elements(shell(me, '/', false, h('p'))).find(e => e.attrs.class === 'legal')
    assert.ok(legal, `legal notice missing for ${me.name}`)
    assert.match(text(legal), /Copyright \(C\) 2026 Ottawa Cloud Consulting Inc\./)
    assert.match(text(legal), /GNU AGPL 3\.0 or later, with no warranty/)
    const links = Object.fromEntries(elements(legal).filter(e => e.tag === 'a').map(e => [text(e), e.attrs.href]))
    assert.deepEqual(links, {
      ...(me.desktop ? { 'User guide': 'https://ottawacloudconsulting.github.io/decant-docs/desktop-guide/' } : {}),
      'Source code': 'https://github.com/OttawaCloudConsulting/decant-server',
      'Licence': 'https://www.gnu.org/licenses/agpl-3.0.html',
      'Third-party notices': 'https://github.com/OttawaCloudConsulting/decant-server/blob/main/THIRD_PARTY_NOTICES.md',
      'CC BY 4.0 licence': 'https://creativecommons.org/licenses/by/4.0/',
    })
  }
})
