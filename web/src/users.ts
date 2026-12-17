// SPDX-License-Identifier: AGPL-3.0-or-later

import { api, ApiError } from './api.ts'
import { confirmedPassword, newPassword, username } from './credentials.ts'
import { draw, field, type Page } from './request-page.ts'
import { banner } from './shell.ts'
import { h, type El } from './tree.ts'

interface User {
  name: string
  display_name: string
  roles: string[]
  break_glass: boolean
  disabled_at?: string
  created_at: string
}

const roles = new Map([
  ['viewer', 'Viewer'], ['developer', 'Developer'], ['security_analyst', 'Security Analyst'],
  ['policy_admin', 'Policy Admin'], ['admin', 'Admin'],
])

export function directory(users: User[], me: Page['me'], message = '') {
  const admin = me.permissions.includes('administer')
  return h('section', { class: 'stack users' },
    h('div', { class: 'line spread' }, h('h1', { tabindex: '-1' }, 'Local users'),
      admin ? h('button', { class: 'primary', id: 'create-user' }, 'Create user') : h('span', { class: 'chip quiet' }, 'View only')),
    ...(message ? [h('p', { role: 'status', class: 'result' }, message)] : []),
    users.length ? h('table', { 'aria-label': 'Local users' },
      h('thead', {}, h('tr', {}, ...['Username', 'Roles', 'Status', 'Created', ...(admin ? ['Actions'] : [])]
        .map(title => h('th', { scope: 'col' }, title)))),
      h('tbody', {}, ...users.map(user => h('tr', {},
        h('th', { scope: 'row' }, user.name, user.name === me.name ? ' (you)' : '', h('small', {}, user.display_name)),
        h('td', {}, user.roles.map(role => roles.get(role) ?? role).join(', ') || 'No role',
          ...(user.break_glass ? [h('small', {}, 'Break-glass Admin')] : [])),
        h('td', {}, user.disabled_at ? h('span', { class: 'chip quiet' }, 'Disabled') : h('span', { class: 'chip ok' }, 'Enabled')),
        h('td', {}, h('time', { datetime: user.created_at }, user.created_at.slice(0, 10))),
        ...(admin ? [h('td', {}, h('button', { 'data-edit': user.name, 'aria-label': 'Edit ' + user.name }, 'Edit'))] : [])))))
      : h('p', {}, 'No local users.'))
}

function checkbox(name: string, label: string, checked: boolean, value = 'on') {
  return h('label', {}, h('input', { type: 'checkbox', name, value, ...(checked ? { checked: '' } : {}) }), label)
}

function form(title: string, action: string, fields: El[], extra: El[] = []) {
  return h('form', { class: 'stack panel user-form', method: 'post' },
    h('h1', { tabindex: '-1' }, title), ...fields,
    h('div', { class: 'problem' }),
    h('div', { class: 'line' },
      h('button', { class: action === 'Delete user' ? 'danger' : 'primary', type: 'submit' }, action),
      h('button', { type: 'button', id: 'cancel' }, 'Cancel')),
    ...extra)
}

export function userEditor(user?: User) {
  return form(user ? 'Edit ' + user.name : 'Create user', user ? 'Save changes' : 'Create user', [
    ...(!user ? [username()] : []),
    h('label', {}, 'Display name (optional)', h('input', { name: 'display_name', value: user?.display_name ?? '' })),
    ...(!user ? newPassword() : []),
    h('fieldset', {}, h('legend', {}, 'Roles'),
      ...Array.from(roles, ([role, label]) => checkbox('role', label, user?.roles.includes(role) ?? false, role))),
    ...(user ? [h('fieldset', {}, h('legend', {}, 'Account access'),
      checkbox('disabled', 'Disable account', !!user.disabled_at),
      h('small', {}, 'Disabling ends active sessions and blocks token use until you enable the account again.'),
      checkbox('break_glass', 'Break-glass Admin', user.break_glass),
      h('small', {}, 'Allow this Admin to sign in when local sign-in is restricted to emergency access.'))] : []),
  ], user ? [h('div', { class: 'line finding' },
    h('button', { type: 'button', id: 'reset-password' }, 'Reset password'),
    h('button', { type: 'button', id: 'delete-user', class: 'danger' }, 'Delete user'))] : [])
}

export function userChanges(data: FormData, user: User) {
  const selected = data.getAll('role').map(String).sort()
  const display = field(data, 'display_name')
  return {
    ...(display !== user.display_name && { display_name: display }),
    ...(selected.join() !== user.roles.join() && { roles: selected }),
    ...(data.has('disabled') !== !!user.disabled_at && { disabled: data.has('disabled') }),
    ...(data.has('break_glass') !== user.break_glass && { break_glass: data.has('break_glass') }),
  }
}

export async function usersPage(page: Page) {
  const { me, signal } = page
  const content = document.getElementById('content')!
  function show(tree: El) {
    draw(content, tree)
    content.querySelector('h1')?.focus()
  }

  async function list(message = '') {
    const { users } = await api<{ users: User[] }>('/users?local=true', 'GET', undefined, signal)
    if (signal.aborted) return
    show(directory(users, me, message))
    if (!me.permissions.includes('administer')) return
    content.querySelector<HTMLButtonElement>('#create-user')!.onclick = () => {
      open(userEditor(), async data => {
        const name = field(data, 'name')
        await api('/users', 'POST', { name, display_name: field(data, 'display_name'),
          roles: data.getAll('role'), password: confirmedPassword(data) }, signal)
        return 'Created ' + name + '.'
      })
    }
    for (const button of content.querySelectorAll<HTMLButtonElement>('[data-edit]')) {
      button.onclick = () => edit(users.find(user => user.name === button.dataset.edit)!)
    }
  }

  function open(tree: El, save: (data: FormData) => Promise<string>, self = false) {
    show(tree)
    const form = content.querySelector('form')!
    form.querySelector<HTMLButtonElement>('#cancel')!.onclick = () => void list().catch(page.fail)
    form.onsubmit = async event => {
      event.preventDefault()
      const buttons = form.querySelectorAll('button')
      if (buttons[0]?.disabled) return
      buttons.forEach(button => { button.disabled = true })
      try {
        const message = await save(new FormData(form))
        if (signal.aborted) return
        form.reset()
        if (self) return location.reload()
        draw(content, h('p', { role: 'status' }, message))
        await list(message)
      } catch (error) {
        if (signal.aborted) return
        if (!form.isConnected || (error instanceof ApiError && error.status === 401)) return page.fail(error)
        buttons.forEach(button => { button.disabled = false })
        draw(form.querySelector('.problem')!, banner(error instanceof Error ? error.message : 'Save failed. Try again.'))
      }
    }
  }

  function edit(user: User) {
    const path = '/users/' + encodeURIComponent(user.name)
    const self = user.name === me.name
    open(userEditor(user), async data => {
      await api(path, 'PATCH', userChanges(data, user), signal)
      return 'Updated ' + user.name + '.'
    }, self)
    content.querySelector<HTMLButtonElement>('#reset-password')!.onclick = () => {
      open(form('Reset password for ' + user.name, 'Reset password', [
        h('p', {}, 'This ends all sessions for this user. Personal tokens stay valid.'), ...newPassword(),
      ]), async data => {
        await api(path + '/password', 'PUT', { password: confirmedPassword(data) }, signal)
        return 'Reset the password for ' + user.name + '.'
      }, self)
    }
    content.querySelector<HTMLButtonElement>('#delete-user')!.onclick = () => {
      open(form('Delete ' + user.name + '?', 'Delete user', [
        h('p', { class: 'warning' }, 'This permanently deletes the account and all its sessions and tokens. The username cannot be reused.'),
      ]), async () => {
        await api(path, 'DELETE', undefined, signal)
        return 'Deleted ' + user.name + '.'
      }, self)
    }
  }

  await list()
}
