// SPDX-License-Identifier: AGPL-3.0-or-later

import { icon } from './icons.ts'
import { username, newPassword } from './credentials.ts'
import { h, type Child, type El } from './tree.ts'
import type { Account, Health, Options } from './api.ts'
import { bugReportLink } from './bug-report.ts'
import { navigation } from './navigation.ts'

const signInErrors = new Map([
  ['unknown_state', 'This sign-in link is no longer valid. Start again in this browser.'],
  ['expired_state', 'The sign-in link expired. Start again.'],
  ['wrong_provider', 'The sign-in provider changed. Choose your provider again.'],
  ['provider_error', 'Your provider declined the sign-in. Try again or contact your administrator.'],
  ['exchange_failed', 'Decant could not finish signing you in. Start again.'],
  ['invalid_claims', 'Your provider returned incomplete or invalid account information. Contact your administrator.'],
  ['name_taken', 'Another account uses this name. Contact your administrator.'],
  ['disabled', 'Your account is disabled. Contact your administrator.'],
  ['provider_unavailable', 'Your provider is unavailable. Try again later.'],
  ['unknown_provider', 'This provider is no longer configured. Choose another sign-in method.'],
  ['rate_limited', 'Too many sign-in attempts. Wait before trying again.'],
  ['internal_error', 'Decant could not complete the request. Try again later.'],
])

export function banner(message: string): El {
  return h('p', { class: 'error', role: 'alert' }, message)
}

function brand(): El {
  return h('a', { class: 'brand', href: '/', 'data-route': '' }, h('img', { src: '/favicon.svg', alt: '' }), 'Decant')
}

function themeButton(dark: boolean): El {
  return h('button', { type: 'button', 'data-theme-toggle': '', title: 'Dark mode', 'aria-pressed': String(dark) },
    icon('moon'), icon('sun'), h('span', { class: 'sr-only' }, 'Dark mode'))
}

function feeds(health: Health | null): El {
  const items: Child[] = []
  if (health) {
    for (const [name, feed] of Object.entries(health.ecosystems)) {
      items.push(h('dt', {}, name), h('dd', { class: feed.state },
        feed.state === 'per_manifest' ? 'Checked per manifest' : feed.state, ...(feed.age ? [h('time', { title: feed.as_of ?? '' }, feed.age.replace(/\.\d+s$/, 's') + ' ago')] : [])))
    }
  }
  return h('section', { class: 'feeds' },
    h('h2', {}, 'Service status'),
    health ? h('p', { class: 'complete' }, 'Decant is online') : h('p', {}, 'Service status unavailable'),
    h('h3', {}, 'OSV advisory feeds'),
    items.length ? h('dl', {}, ...items) : h('p', {}, 'No feed data available.'))
}

function references(): El {
  const links = {
    'OSV': 'https://osv.dev/', 'NVD': 'https://nvd.nist.gov/', 'CVE': 'https://www.cve.org/',
    'Source code': 'https://github.com/OttawaCloudConsulting/decant-server',
    'GNU AGPL 3.0 licence': 'https://www.gnu.org/licenses/agpl-3.0.html',
    'MIT licence': 'https://opensource.org/license/mit',
    'Apache 2.0 licence': 'https://www.apache.org/licenses/LICENSE-2.0',
    'CC BY 4.0 licence': 'https://creativecommons.org/licenses/by/4.0/',
  }
  return h('nav', { 'aria-label': 'Public resources', class: 'resources' },
    ...Object.entries(links).map(([name, href]) => h('a', { href, target: '_blank', rel: 'noopener noreferrer' }, name)))
}

const userGuide = 'https://ottawacloudconsulting.github.io/decant-docs/desktop-guide/'

// Advisory credits name their licences; most are CC BY 4.0, which asks for a link to it.
const notices = 'https://github.com/OttawaCloudConsulting/decant-server/blob/main/THIRD_PARTY_NOTICES.md'

// AGPL-3.0 section 0 "Appropriate Legal Notices": copyright, no warranty, where to read the
// licence, and (section 13) where to get the source. The signed-out page carries the same
// links, but signed-in users and the desktop app, which never signs out, see only this.
function legalNotice(desktop: boolean, bugReports: boolean): El {
  const link = (href: string, label: string) => h('a', { href, target: '_blank', rel: 'noopener noreferrer' }, label)
  return h('footer', { class: 'legal', 'aria-label': 'Legal notices' },
    h('small', {}, 'Copyright (C) 2026 Ottawa Cloud Consulting Inc. Free software under the GNU AGPL 3.0 or later, with no warranty.'),
    h('small', {}, ...(bugReports ? [bugReportLink('Report a bug'), ' · '] : []), ...(desktop ? [link(userGuide, 'User guide'), ' · '] : []),
      link('https://github.com/OttawaCloudConsulting/decant-server', 'Source code'), ' · ',
      link('https://www.gnu.org/licenses/agpl-3.0.html', 'Licence'), ' · ',
      link(notices, 'Third-party notices'), ' · ',
      link('https://creativecommons.org/licenses/by/4.0/', 'CC BY 4.0 licence')))
}

export function signedOut(options: Options, health: Health | null, next: string, error: string | null, dark: boolean): El {
  const methods: El[] = []
  for (const provider of options.providers) {
    const href = '/api/v1/auth/' + encodeURIComponent(provider.id) + '/start?next=' + encodeURIComponent(next)
    methods.push(provider.available
      ? h('a', { class: 'provider', href }, 'Continue with ', provider.id)
      : h('button', { type: 'button', disabled: '' }, provider.id, ' is unavailable'))
  }
  const signIn = [
    ...methods,
    h('form', { id: 'password', method: 'post' },
      ...(methods.length ? [h('h2', {}, 'Local account')] : []),
      ...(options.local === 'break_glass_only' ? [h('p', {}, 'Password sign-in is limited to the emergency administrator account.')] : []),
      h('label', {}, 'Account name', h('input', { name: 'name', required: '', autocomplete: 'username' })),
      h('label', {}, 'Password', h('input', { type: 'password', name: 'password', required: '', autocomplete: 'current-password' })),
      h('button', { class: 'primary' }, 'Sign in with password')),
  ]
  return h('div', { class: 'welcome' },
    h('header', {}, brand(), themeButton(dark)),
    h('main', {},
      h('section', { class: 'signin' },
        h('h1', {}, options.bootstrap_open ? 'Create the first Admin' : 'Sign in to Decant'),
        h('div', { id: 'notice' }, ...(error ? [banner(signInErrors.get(error) ?? 'Sign-in failed. Try again.')] : [])),
        ...(options.bootstrap_open ? [
          h('form', { id: 'bootstrap', method: 'post' },
            h('label', {}, 'Bootstrap token',
              h('input', { name: 'token', type: 'password', autocomplete: 'off', required: '', placeholder: 'Paste the initial token' }),
              h('small', {}, 'Use the value of ', h('code', {}, 'DECANT_BOOTSTRAP_TOKEN'), ' from your deployment.')),
            username(), ...newPassword(),
            h('button', { class: 'primary' }, 'Create Admin')),
          h('details', {}, h('summary', {}, 'Already have an account? Sign in'), h('div', { class: 'stack' }, ...signIn)),
        ] : signIn)),
      h('aside', {}, feeds(health), references())))
}

export function lookupForm(id: string, help?: string): El {
  return h('form', { id, class: 'lookup', role: 'search', 'aria-label': 'Request lookup' },
    icon('/requests'), h('input', { name: 'id', required: '', 'aria-label': 'Request ID', placeholder: 'Request ID', autocomplete: 'off', spellcheck: 'false',
      ...(help ? { 'aria-describedby': help } : {}) }),
    h('button', { class: 'primary' }, 'Inspect'))
}

export function shell(account: Account, path: string, dark: boolean, page: El): El {
  const links = navigation(account).map(([href, title]) =>
    h('a', { href, 'data-route': '', 'aria-current': path === href || (href === '/requests' && path.startsWith('/requests/')) ? 'page' : 'false' }, icon(href), h('span', {}, title)))
  return h('div', { class: 'console' },
    h('aside', { class: 'rail' }, brand(),
      h('nav', { id: 'navigation', 'aria-label': 'Main' }, ...links),
      account.desktop ? h('div', { class: 'account' },
        h('span', { class: 'avatar' }, icon('shield')),
        h('div', {}, h('strong', {}, 'This computer'), h('small', {}, 'Local admin'))) :
      h('div', { class: 'account' },
        h('span', { class: 'avatar', 'aria-hidden': 'true' }, account.name.slice(0, 1).toUpperCase()),
        h('div', {}, h('strong', {}, account.name),
          h('small', {}, (account.roles ?? []).map(r => r.replaceAll('_', ' ')).join(', ') || 'No role')),
        h('button', { type: 'button', id: 'sign-out', title: 'Sign out', 'aria-label': 'Sign out' }, icon('exit'))),
      legalNotice(!!account.desktop, !!account.bug_reports)),
    h('header', {},
      h('button', { id: 'menu', 'aria-expanded': 'false', 'aria-controls': 'navigation', 'aria-label': 'Menu' }, icon('menu')),
      ...(path === '/' && account.permissions.includes('read_dashboards') ? [h('h1', {}, 'Dashboard')] : []),
      ...(path === '/exceptions' && account.permissions.includes('decide_exception') ? [h('h1', {}, 'Exception queue')] : []),
      ...(account.permissions.includes('explain_own') ? [lookupForm('jump')] : []),
      ...(path === '/' && account.permissions.includes('read_dashboards')
        ? [h('button', { type: 'button', id: 'home-refresh', title: 'Refresh', 'aria-label': 'Refresh' }, icon('refresh'))] : []),
      themeButton(dark)),
    h('main', { tabindex: '-1' }, h('div', { id: 'notice' }), h('div', { id: 'content' }, page)))
}
