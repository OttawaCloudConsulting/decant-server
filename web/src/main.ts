// SPDX-License-Identifier: AGPL-3.0-or-later

import { confirmedPassword } from './credentials.ts'
import { usersPage } from './users.ts'
import { policyPage } from './policy.ts'
import { dashboardsPage } from './dashboards.ts'
import { developerPage } from './developer.ts'
import { securityPage } from './security.ts'
import { requests, myExceptions } from './request-page.ts'
import { bugReportPage } from './bug-report.ts'
import { requestLookup } from './requests.ts'
import { api, ApiError, returnPath, signInPath, type Account, type Health, type Options } from './api.ts'
import { homePage } from './home.ts'
import { navigation, openDesktopSettings, requestPath } from './navigation.ts'
import { render } from './render.ts'
import { banner, shell, signedOut } from './shell.ts'
import { setPlatform, shortcut } from './desktop.ts'
import { h, type El } from './tree.ts'

const app = document.getElementById('app')!
let account: Account | undefined
let dark = matchMedia('(prefers-color-scheme: dark)').matches
try {
  const preference = localStorage.getItem('decant-theme')
  if (preference) dark = preference === 'dark'
} catch { /* Storage may be disabled. */ }
let current = new AbortController()

function theme() {
  document.documentElement.dataset.theme = dark ? 'dark' : 'light'
}

function show(element: Element, tree: El) {
  element.replaceChildren(render(document, tree))
}

function here() {
  return location.pathname + location.search
}

function next() {
  return returnPath(new URLSearchParams(location.search).get('next'))
}

function navigate(path: string, replace = false) {
  if (replace) history.replaceState(null, '', path)
  else history.pushState(null, '', path)
  void route()
}

function fail(error: unknown) {
  if (error instanceof DOMException && error.name === 'AbortError') return
  if (error instanceof ApiError && error.status === 401 && account) {
    account = undefined
    navigate(signInPath(here()), true)
    return
  }
  const message = error instanceof Error ? error.message : 'Cannot reach Decant. Try again.'
  const notice = document.getElementById('notice')
  if (notice) show(notice, banner(message))
  else show(app, h('main', { class: 'welcome' }, banner(message), h('a', { href: account?.desktop ? '/' : here() }, 'Retry')))
}

async function signInPage(signal: AbortSignal) {
  const [options, health] = await Promise.all([
    api<Options>('/sign-in-options', 'GET', undefined, signal),
    api<Health>('/health', 'GET', undefined, signal).catch(() => null),
  ])
  if (signal.aborted) return
  document.title = options.bootstrap_open ? 'Create the first Admin · Decant' : 'Sign in · Decant'
  show(app, signedOut(options, health, next(), new URLSearchParams(location.search).get('error'), dark))
}

async function signedInPage(me: Account, signal: AbortSignal) {
  const path = location.pathname
  const bug = !!me.bug_reports && path === '/report-bug'
  const found = navigation(me).find(([href]) => href === path || (href === '/requests' && path.startsWith('/requests/')))
  const title = bug ? 'Report a bug' : found?.[1] ?? (path === '/' ? 'No role assigned' : 'Page unavailable')
  document.title = title + ' · Decant'
  const detail = found ? (path.startsWith('/requests/') ? h('code', {}, path.slice(10)) : '')
    : bug ? '' : h('p', {}, path === '/' ? 'Ask an administrator for a role to access Decant.' : 'Check the address or choose a page from the menu.')
  const view = found?.[0] === '/requests' ? requestLookup() : h('section', {}, h('h1', {}, title), detail)
  show(app, shell(me, path, dark, view))
  app.querySelector('main')?.focus()
  const page = { me, signal, navigate, fail: (err: unknown) => { if (!signal.aborted) fail(err) } }
  if (bug) return bugReportPage(page)
  if (found?.[0] === '/') return homePage(page)
  if (found?.[0] === '/requests') await requests(page)
  if (found?.[0] === '/exceptions/mine') await myExceptions(page)
  if (found?.[0] === '/users') await usersPage(page)
  if (found || !me.desktop) await developerPage(page, path)
  if (found?.[0] === '/rules' || found?.[0] === '/settings') await policyPage(page, found[0])
  if (found?.[0] === '/dashboards') await dashboardsPage(page, here())
  if (found?.[0] === '/exceptions' || found?.[0] === '/audit') await securityPage(page, found[0])
}

async function route() {
  current.abort()
  current = new AbortController()
  const { signal } = current
  try {
    if (!account) {
      if (location.pathname !== '/' && location.pathname !== '/sign-in') {
        history.replaceState(null, '', signInPath(here()))
      }
      app.replaceChildren()
      await signInPage(signal)
      return
    }
    if (location.pathname === '/sign-in') history.replaceState(null, '', next())
    await signedInPage(account, signal)
  } catch (error) {
    if (!signal.aborted) fail(error)
  }
}

async function boot() {
  try {
    account = await api<Account>('/me')
    setPlatform(account.platform)
    if (account.desktop) {
      window.runtime?.EventsOn('open-settings', openSettings)
      window.runtime?.EventsOn('report-bug', () => navigate('/report-bug'))
    }
  } catch (error) {
    if (!(error instanceof ApiError && error.status === 401)) throw error
  }
  await route()
}

async function submit(form: HTMLFormElement) {
  const data = new FormData(form)
  if (form.getAttribute('id') === 'jump' || form.getAttribute('id') === 'inspect') {
    navigate(requestPath(String(data.get('id'))))
  } else if (form.id === 'bootstrap') {
    const submit = form.querySelector('button')!
    const signal = current.signal
    const name = String(data.get('name')).trim()
    submit.disabled = true
    try {
      await api('/bootstrap', 'POST', { token: data.get('token'), name, password: confirmedPassword(data) }, signal)
      form.reset()
      await signInPage(signal)
      if (signal.aborted) return
      show(document.getElementById('notice')!, h('p', { role: 'status' }, 'Admin created. Sign in with your new password.'))
      app.querySelector<HTMLInputElement>('#password [name=name]')!.value = name
      app.querySelector<HTMLInputElement>('#password [name=password]')!.focus()
    } finally {
      submit.disabled = false
    }
  } else if (form.getAttribute('id') === 'password') {
    const submit = form.querySelector('button')!
    submit.disabled = true
    try {
      await api('/sign-in', 'POST', { name: data.get('name'), password: data.get('password') })
      form.reset()
      await boot()
    } finally {
      submit.disabled = false
    }
  }
}

app.addEventListener('submit', event => {
  if (!(event.target instanceof HTMLFormElement)) return
  event.preventDefault()
  void submit(event.target).catch(fail)
})

app.addEventListener('click', event => {
  if (!(event.target instanceof Element)) return
  const control = event.target.closest('button, a')
  if (!control) return
  if (account?.desktop && control instanceof HTMLAnchorElement && control.target === '_blank') {
    event.preventDefault()
    if (control.protocol !== 'https:') return
    if (window.runtime) window.runtime.BrowserOpenURL(control.href)
    else fail(new Error('Could not open this link. Restart Decant to restore desktop controls.'))
  } else if (control.matches('[data-theme-toggle]')) {
    dark = !dark
    theme()
    try { localStorage.setItem('decant-theme', dark ? 'dark' : 'light') } catch { /* Use this tab only. */ }
    control.setAttribute('aria-pressed', String(dark))
  } else if (control.id === 'menu') {
    const open = app.querySelector('.rail')?.classList.toggle('open')
    control.setAttribute('aria-expanded', String(open))
  } else if (control.id === 'sign-out') {
    void api('/sign-out', 'POST').then(() => {
      account = undefined
      navigate('/sign-in', true)
    }).catch(fail)
  } else if (control instanceof HTMLAnchorElement && control.hasAttribute('data-route') &&
             (account?.desktop || (!event.metaKey && !event.ctrlKey && !event.altKey && !event.shiftKey))) {
    event.preventDefault()
    navigate(control.pathname + control.search)
  }
})

function openSettings() {
  openDesktopSettings(account, location.pathname, navigate)
}

window.addEventListener('keydown', event => {
  const command = account?.desktop ? shortcut(event) : undefined
  if (!command) return
  event.preventDefault()
  if (command === 'settings') openSettings()
  else history.go(command === 'back' ? -1 : 1)
})
window.addEventListener('popstate', () => void route())
theme()
void boot().catch(fail)
