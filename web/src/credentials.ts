// SPDX-License-Identifier: AGPL-3.0-or-later

import { h } from './tree.ts'

export function username() {
  return h('label', {}, 'Username',
    h('input', { name: 'name', required: '', autocomplete: 'username', autocapitalize: 'none', spellcheck: 'false',
      maxlength: '63', placeholder: 'e.g. alex', 'aria-describedby': 'username-help' }),
    h('small', { id: 'username-help' }, 'Use lowercase letters, digits and internal hyphens. “admin” and “anonymous” are reserved.'))
}

export function newPassword() {
  const attrs = { type: 'password', required: '', autocomplete: 'new-password', minlength: '15' }
  return [
    h('label', {}, 'New password', h('input', { ...attrs, name: 'password', 'aria-describedby': 'password-help' }),
      h('small', { id: 'password-help' }, 'Use at least 15 characters.')),
    h('label', {}, 'Confirm password', h('input', { ...attrs, name: 'confirm' })),
  ]
}

export function confirmedPassword(data: FormData) {
  const password = data.get('password')
  if (!password || password !== data.get('confirm')) throw new Error('The passwords do not match. Enter them again.')
  return password
}
