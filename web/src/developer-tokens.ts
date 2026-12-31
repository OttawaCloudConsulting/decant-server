// SPDX-License-Identifier: AGPL-3.0-or-later

import { ecosystemNames, type Repositories } from './decisions.ts'
import { h, type El } from './tree.ts'

export interface Token {
  id: string; account: string; purpose: string; repositories: string[]
  created_at: string; expires_at?: string; revoked_at?: string; secret?: string
}
export interface Snippet { repository: string; file: string; text: string }

const shellDoubleQuoted = (s: string) => s.replace(/["\\$`]/g, '\\$&')
const username = '__token__'
const day = (iso?: string) => iso ? h('time', { datetime: iso }, iso.slice(0, 10)) : h('span', {}, 'Never')
const xml = (s: string) => s.replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`)

export function tokenState(t: Token, now: number): 'active' | 'expired' | 'revoked' {
  if (t.revoked_at) return 'revoked'
  return t.expires_at && Date.parse(t.expires_at) <= now ? 'expired' : 'active'
}

export function tokenRequest(purpose: string, repositories: string[], days: string, now: number) {
  if (purpose === 'pull' && !repositories.length) throw new Error('Choose at least one repository for a pull token.')
  let expires: string | undefined
  if (days.trim()) {
    const n = Number(days)
    if (!Number.isInteger(n) || n < 1 || n > 365) throw new Error('Choose an expiry from 1 to 365 days, or leave it empty for 90 days.')
    expires = new Date(now + n * 86_400_000).toISOString()
  }
  return { purpose, ...(purpose === 'pull' ? { repositories } : {}), ...(expires ? { expires_at: expires } : {}) }
}

export function secretBanner(secret: string): El {
  return h('section', { id: 'secret-panel', class: 'panel stack secret', tabindex: '-1', 'aria-labelledby': 'secret-title' },
    h('h2', { id: 'secret-title' }, 'Copy your new token now'),
    h('p', {}, 'Decant shows this secret once. Keep it in a password manager or your CI secret store, and set it as DECANT_TOKEN for the client setup below.'),
    h('div', { class: 'line' },
      h('input', { id: 'secret', readonly: '', value: secret, 'aria-label': 'Token secret', spellcheck: 'false', autocomplete: 'off' }),
      h('button', { type: 'button', 'data-copy': 'secret' }, 'Copy')),
    h('button', { type: 'button', id: 'secret-done' }, 'I have stored it'))
}

export function tokenForm(config: Repositories): El {
  return h('form', { id: 'token-create', class: 'panel stack' },
    h('h2', {}, 'Create a token'),
    h('fieldset', { class: 'choices' }, h('legend', {}, 'Purpose'),
      h('label', {}, h('input', { type: 'radio', name: 'purpose', value: 'pull', checked: '' }), 'Pull packages, images or charts'),
      h('label', {}, h('input', { type: 'radio', name: 'purpose', value: 'api' }), 'Call the Decant API with your roles')),
    h('fieldset', { id: 'token-repositories', class: 'choices' }, h('legend', {}, 'Repositories it may pull from'),
      ...config.repositories.map(r => h('label', {},
        h('input', { type: 'checkbox', name: 'repository', value: r.id, checked: '' }), r.id, h('small', {}, r.ecosystem)))),
    h('label', {}, 'Expires after (days)',
      h('input', { type: 'number', name: 'days', min: '1', max: '365', step: '1', inputmode: 'numeric', placeholder: '90' })),
    h('small', {}, 'Leave empty for 90 days. A token lasts at most 365 days.'),
    h('div', { id: 'token-status', role: 'status' }),
    h('button', { class: 'primary' }, 'Create token'))
}

function actions(t: Token, now: number, confirm?: string): El {
  if (tokenState(t, now) !== 'active') return h('td', {})
  if (confirm !== t.id) {
    return h('td', {}, h('button', { type: 'button', 'data-revoke': t.id, 'aria-label': 'Revoke token ' + t.id }, 'Revoke'))
  }
  return h('td', {}, h('div', { class: 'line' },
    h('span', {}, 'Clients using it stop working.'),
    h('button', { type: 'button', class: 'danger', 'data-revoke-confirm': t.id }, 'Revoke token'),
    h('button', { type: 'button', 'data-revoke-cancel': t.id }, 'Keep')))
}

export function tokenList(tokens: readonly Token[], now: number, confirm?: string): El {
  return h('section', { class: 'stack' },
    h('h2', { id: 'token-list-title', tabindex: '-1' }, 'Your tokens'),
    tokens.length
      ? h('div', { class: 'table-scroll', role: 'region', 'aria-labelledby': 'token-list-title', tabindex: '0' },
        h('table', {}, h('thead', {}, h('tr', {}, ...['Token', 'Purpose', 'Repositories', 'Created', 'Expires', 'Status', 'Action']
          .map(t => h('th', { scope: 'col' }, t)))),
        h('tbody', {}, ...[...tokens].reverse().map(t => {
          const state = tokenState(t, now)
          return h('tr', {},
            h('th', { scope: 'row' }, h('code', {}, t.id)),
            h('td', {}, t.purpose),
            h('td', {}, t.repositories.join(', ') || 'None'),
            h('td', {}, day(t.created_at)),
            h('td', {}, day(t.expires_at)),
            h('td', {}, h('span', { class: 'state ' + state }, state)),
            actions(t, now, confirm))
        }))))
      : h('p', {}, 'You have no personal tokens.'))
}

function gateway(value: string): URL | null {
  try {
    const url = new URL(value)
    return url.protocol === 'http:' || url.protocol === 'https:' ? url : null
  } catch {
    return null
  }
}

export function snippet(ecosystem: string, repository: string, gatewayURL: string, helmMode?: 'index'): Snippet | null {
  const url = gateway(gatewayURL)
  if (!url) return null
  const host = url.host
  const prefix = url.pathname.replace(/\/+$/, '') + '/' + encodeURIComponent(repository) + '/'
  const base = url.protocol + '//' + host + prefix
  const http = url.protocol === 'http:'
  switch (ecosystem) {
    case 'oci':
    case 'helm': {
      if (url.pathname !== '/') return null
      if (ecosystem === 'helm' && helmMode === 'index') {
        const text = `printf '%s\\n' "$DECANT_TOKEN" | helm repo add ${repository} "${shellDoubleQuoted(base)}" --username decant --password-stdin\n` +
          `helm repo update ${repository}\nhelm pull ${repository}/my-chart --version 1.2.3\n`
        return { repository, file: 'Shell or CI job', text }
      }
      const registry = shellDoubleQuoted(host)
      const path = registry + '/' + encodeURIComponent(repository)
      const plain = http ? ' --plain-http' : ''
      const client = ecosystem === 'oci' ? 'docker' : 'helm registry'
      const login = `printf '%s\\n' "$DECANT_TOKEN" | ${client} login "${registry}" --username decant --password-stdin`
      const text = ecosystem === 'oci'
        ? `${login}\ndocker pull "${path}/library/alpine:3.22"\n`
        : `${login}${plain}\nhelm pull "oci://${path}/my-chart" --version 1.2.3${plain}\n`
      return { repository, file: 'Shell or CI job', text }
    }
    case 'npm':
      return { repository, file: '.npmrc', text: `registry=${base}\n//${host}${prefix}:_authToken=\${DECANT_TOKEN}\n` }
    case 'pypi': {
      const loopback = /^(localhost|127\.\d+\.\d+\.\d+|\[::1\])$/.test(url.hostname)
      return { repository, file: 'Shell profile or CI environment',
        text: `export PIP_INDEX_URL="${url.protocol}//${username}:\${DECANT_TOKEN}@${shellDoubleQuoted(host + prefix)}simple/"\n` +
          (http && !loopback ? `export PIP_TRUSTED_HOST="${shellDoubleQuoted(host)}"\n` : '') }
    }
    case 'maven':
      return { repository, file: '~/.m2/settings.xml', text: `<settings>
  <mirrors>
    <mirror>
      <id>decant</id>
      <mirrorOf>*</mirrorOf>
      <url>${xml(base)}</url>
    </mirror>
  </mirrors>
  <servers>
    <server>
      <id>decant</id>
      <username>${username}</username>
      <password>\${env.DECANT_TOKEN}</password>
    </server>
  </servers>
  <profiles>
    <profile>
      <id>decant</id>
      <properties>
        <aether.transport.http.preemptiveAuth>true</aether.transport.http.preemptiveAuth>
      </properties>
    </profile>
  </profiles>
  <activeProfiles>
    <activeProfile>decant</activeProfile>
  </activeProfiles>
</settings>
` }
    case 'nuget':
      return { repository, file: 'nuget.config', text: `<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <packageSources>
    <clear />
    <add key="decant" value="${xml(base)}v3/index.json"${http ? ' allowInsecureConnections="true"' : ''} />
  </packageSources>
  <packageSourceCredentials>
    <decant>
      <add key="Username" value="${username}" />
      <add key="ClearTextPassword" value="%DECANT_TOKEN%" />
    </decant>
  </packageSourceCredentials>
</configuration>
` }
    case 'go':
      return { repository, file: '~/.netrc and shell environment', text: `printf 'machine %s login %s password %s\\n' "${shellDoubleQuoted(host)}" "${username}" "$DECANT_TOKEN" >> ~/.netrc\nchmod 600 ~/.netrc\nexport GOPROXY="${shellDoubleQuoted(base)}"\n` }
    case 'rubygems':
      return { repository, file: 'Bundler config or gem command', text: `bundle config set --local mirror.https://rubygems.org "${shellDoubleQuoted(base)}"\nbundle config set --local "${shellDoubleQuoted(base)}" "${username}:$DECANT_TOKEN"\n# Or for gem install:\ngem install <gem> --clear-sources --source "${url.protocol}//${username}:\${DECANT_TOKEN}@${shellDoubleQuoted(host + prefix)}"\n` }
    case 'cargo': {
      const tomlString = (s: string) => s.replace(/["\\]/g, '\\$&')
      return {
        repository,
        file: '.cargo/config.toml and shell environment',
        text: `[source.crates-io]\nreplace-with = "decant"\n\n[registries.decant]\nindex = "sparse+${tomlString(base)}"\ncredential-provider = "cargo:token"\n\n# Shell environment:\nexport CARGO_REGISTRIES_DECANT_TOKEN="$DECANT_TOKEN"\n`,
      }
    }
    case 'composer':
      return { repository, file: 'auth.json and composer.json', text: `composer config --auth "http-basic.${shellDoubleQuoted(host)}" "${username}" "$DECANT_TOKEN"\ncomposer config repositories.packagist false\ncomposer config repositories.decant composer "${shellDoubleQuoted(base)}"\n` +
        (http ? 'composer config secure-http false\n' : '') }
  }
  return null
}

const notes: Readonly<Record<string, (host: string) => string>> = {
  npm: host => `npm sends the token only to the host in the registry line, so keep ${host} exactly as written. To npm, localhost and 127.0.0.1 are different hosts.`,
  pypi: () => `pip sends the token as the password. Decant ignores the user name, ${username}, which must not contain a colon.`,
  maven: () => 'mvn sends credentials only after a 401 challenge. The active decant profile sets aether.transport.http.preemptiveAuth, so Maven identifies you on the first request even when the repository allows anonymous downloads.',
  nuget: () => 'dotnet sends credentials only after a 401 challenge, and no setting changes that. On a repository that admits anonymous clients, dotnet pulls anonymously, so use one that requires a token.',
  go: () => 'Go reads credentials from ~/.netrc (_netrc on Windows) for HTTPS proxies only, and never from the GOPROXY URL. Omit |direct so a refused module does not fall back to its source repository.',
  rubygems: () => 'Bundler stores per-host credentials in .bundle/config (never write tokens into Gemfile). A second source in Gemfile, or git: and path: gems, bypass Decant.',
  cargo: () => 'Cargo sends credentials only after a 401 challenge on config.json. On a repository that admits anonymous callers, Cargo gets a 200 and never sends its token, so pulls are recorded as anonymous. Use a repository that requires a token.',
  composer: () => 'Composer writes http-basic credentials to auth.json (keep auth.json out of version control), never to composer.json. Disabling packagist.org prevents Composer from bypassing Decant.',
  oci: () => 'Replace library/alpine:3.22 with the image and tag you need. To pin an image, replace :3.22 with @ followed by the full sha256 digest.',
  helm: () => 'Replace my-chart and 1.2.3 with your chart name and version.',
}

export function snippets(config: Repositories): El {
  const url = gateway(config.gateway_url)
  if (!url) {
    return h('section', { class: 'stack' }, h('h2', {}, 'Client setup'),
      h('p', { class: 'warning' }, 'The gateway URL (gateway_url) is not configured, so Decant cannot write settings for npm, pip, Maven, NuGet, Go, RubyGems, Cargo or Composer, or registry commands for Docker and Helm. Ask an administrator to set it.'))
  }
  let n = 0
  return h('section', { class: 'stack' }, h('h2', {}, 'Client setup'),
    h('p', {}, 'Each snippet reads a pull token from the DECANT_TOKEN environment variable. Set it first, for example with ',
      h('code', {}, 'export DECANT_TOKEN=…'), '.'),
    ...Object.entries(ecosystemNames).flatMap(([eco, name]) => {
      const registry = eco === 'oci' || eco === 'helm'
      const repos = config.repositories.filter(r => r.ecosystem === eco)
      if (registry && !repos.length) return []
      if (registry && url.pathname !== '/') return h('p', { class: 'warning' },
        name, ' requires a registry host without a path. Ask an administrator to check gateway_url.')
      const blocks = repos.flatMap(repo => {
        const s = snippet(eco, repo.id, config.gateway_url, repo.helm_mode)
        if (!s) return []
        const target = 'snippet-' + ++n
        return [h('div', { class: 'snippet stack' },
          h('div', { class: 'line' }, h('strong', {}, s.repository), h('small', {}, s.file),
            h('button', { type: 'button', 'data-copy': target, 'aria-label': `Copy ${name} settings for ${s.repository}` }, 'Copy')),
          h('pre', { id: target, tabindex: '0' }, h('code', {}, s.text)))]
      })
      return h('section', { class: 'panel stack', 'data-ecosystem': eco }, h('h3', {}, name),
        ...(registry && url.protocol === 'http:' ? [h('p', { class: 'warning' },
          'This registry uses HTTP. Use HTTPS outside local testing to protect your token.')] : []),
        ...(blocks.length ? [...blocks, h('p', {}, notes[eco]?.(url.host) ?? '')] : [h('p', {}, 'No ', name, ' repository is configured.')]))
    }))
}

export function tokensView(tokens: readonly Token[], config: Repositories, now: number): El {
  return h('section', { class: 'stack developer' },
    h('h1', {}, 'Personal tokens'),
    h('p', {}, 'A personal token acts as you. A pull token lets package clients fetch from the repositories you choose, and an API token calls the Decant API with your current roles.'),
    h('div', { id: 'token-secret' }),
    tokenForm(config),
    h('div', { id: 'token-notice', role: 'status' }),
    h('div', { id: 'token-list' }, tokenList(tokens, now)),
    snippets(config))
}
