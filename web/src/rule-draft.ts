// SPDX-License-Identifier: AGPL-3.0-or-later

import type { Account } from './api.ts'
import type { AuditEvent, PackageRef } from './decisions.ts'
import type { Page } from './request-page.ts'
import { h, type El } from './tree.ts'

// A draft is the target that Add Rule sends to the Rules page, as query parameters of these names.
// A value that the sender does not know is left out, and the Rules page asks for it.
const params = ['ecosystem', 'repository', 'package', 'version'] as const
export type RuleDraft = Partial<Record<typeof params[number], string>>

export function ociDigest(value?: string): value is string {
  return /^sha256:[0-9a-f]{64}$/.test(value ?? '')
}

export function draftPath(draft: RuleDraft): string {
  const query = new URLSearchParams()
  for (const name of params) if (draft[name]) query.set(name, draft[name])
  return '/rules?' + query
}

export function ruleDraft(search: string): RuleDraft | undefined {
  const query = new URLSearchParams(search)
  if (!params.some(name => query.has(name))) return undefined
  return Object.fromEntries(params.flatMap(name => {
    const value = query.get(name)?.trim()
    return value ? [[name, value]] : []
  }))
}

// Rules match an image only by its manifest digest, never by a tag. A chart's digest covers
// its images and is not its version, so only OCI falls back to the digest.
export function packageDraft(repository: string | undefined, pkg: PackageRef, version?: string, digest?: string): RuleDraft {
  const exact = pkg.ecosystem !== 'oci' ? version : [version, digest].find(ociDigest)
  return { ecosystem: pkg.ecosystem, package: pkg.name, ...(repository ? { repository } : {}), ...(exact ? { version: exact } : {}) }
}

export function eventDraft(event: AuditEvent, version = event.version): RuleDraft | undefined {
  if (!event.package) return undefined
  // A blob_denied event's version is the layer's digest, which no rule matches.
  return packageDraft(event.repository, event.package, event.kind === 'blob_denied' ? undefined : version, event.detail?.digest)
}

export function mayAddRule(me: Account): boolean {
  return me.permissions.includes('read_policy') && me.permissions.includes('write_policy')
}

export function addRuleButton(draft: RuleDraft): El {
  const subject = [draft.package, draft.version].filter(Boolean).join(' ')
  return h('button', { type: 'button', class: 'add-rule', 'data-add-rule': draftPath(draft), 'aria-label': 'Add Rule for ' + subject }, 'Add Rule')
}

export function bindAddRule(content: HTMLElement, { signal, navigate }: Page) {
  content.addEventListener('click', event => {
    const button = event.target instanceof Element ? event.target.closest<HTMLButtonElement>('[data-add-rule]') : null
    if (button) navigate(button.getAttribute('data-add-rule')!)
  }, { signal })
}
