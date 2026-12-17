// SPDX-License-Identifier: AGPL-3.0-or-later

'use strict'

// The oracle for scripts/vercmp-crosscheck: Node semver in strict mode.
// It reads one JSON request on stdin and writes one JSON answer on stdout.
//
//   {"op": "valid", "versions": [s...]}           -> {"valid": [bool...]}
//   {"op": "order", "versions": [s...]}           -> {"ranks": [int...]}   s must be valid
//   {"op": "sort", "lists": [[s...]...]}          -> {"lists": [[s...]...]} stable sort, valid only
//   {"op": "contains", "jobs": [{set, versions}]} -> {"answers": ["TFE..."...]}
//
// A contains answer is T when an exact version or a range holds the version, otherwise E
// when the version or a bound that decides a range is not valid semver, otherwise F.
// Ranges are compared with semver.compare against their bounds, never semver.satisfies:
// satisfies leaves prereleases out of plain ranges.

const semver = require('semver')

const parse = (s) => semver.parse(s)

const answer = (set, s) => {
  if (set.All) {
    return 'T'
  }
  const v = parse(s)
  if (v === null) {
    return 'E'
  }
  let unknown = false
  for (const e of set.Exact || []) {
    const x = parse(e)
    if (x === null) {
      unknown = true
    } else if (v.compare(x) === 0) {
      return 'T'
    }
  }
  for (const r of set.Ranges || []) {
    const got = inRange(v, r)
    if (got === 'T') {
      return 'T'
    }
    if (got === 'E') {
      unknown = true
    }
  }
  return unknown ? 'E' : 'F'
}

const inRange = (v, r) => {
  if (r.Fixed && r.LastAffected) {
    return 'E'
  }
  let unknown = false
  if (r.Introduced) {
    const lo = parse(r.Introduced)
    if (lo === null) {
      unknown = true
    } else if (v.compare(lo) < 0) {
      return 'F'
    }
  }
  const hiText = r.Fixed || r.LastAffected
  if (hiText) {
    const hi = parse(hiText)
    if (hi === null) {
      unknown = true
    } else {
      const c = v.compare(hi)
      if (c > 0 || (c === 0 && r.Fixed)) {
        return 'F'
      }
    }
  }
  return unknown ? 'E' : 'T'
}

const ranks = (versions) => {
  const parsed = versions.map((s, i) => ({ s, i, v: parse(s) }))
  for (const p of parsed) {
    if (p.v === null) {
      throw new Error(`order: not valid: ${JSON.stringify(p.s)}`)
    }
  }
  const sorted = [...parsed].sort((a, b) => a.v.compare(b.v))
  const out = new Array(versions.length)
  let rank = 0
  sorted.forEach((p, k) => {
    if (k > 0 && sorted[k - 1].v.compare(p.v) !== 0) {
      rank++
    }
    out[p.i] = rank
  })
  for (const a of parsed) {
    for (const b of parsed) {
      const want = Math.sign(out[a.i] - out[b.i])
      if (a.v.compare(b.v) !== want) {
        throw new Error(`order: not a total preorder at ${a.s} and ${b.s}`)
      }
    }
  }
  return out
}

const handle = (req) => {
  switch (req.op) {
    case 'valid':
      return { valid: req.versions.map((s) => semver.valid(s) !== null) }
    case 'order':
      return { ranks: ranks(req.versions) }
    case 'sort':
      return { lists: req.lists.map((l) => l.map(parse).sort((a, b) => a.compare(b)).map((v) => v.raw)) }
    case 'contains':
      return { answers: req.jobs.map((j) => j.versions.map((s) => answer(j.set, s)).join('')) }
  }
  throw new Error(`unknown op ${req.op}`)
}

const chunks = []
process.stdin.on('data', (c) => chunks.push(c))
process.stdin.on('end', () => {
  const req = JSON.parse(Buffer.concat(chunks).toString('utf8'))
  const res = handle(req)
  res.semver = require('semver/package.json').version
  process.stdout.write(JSON.stringify(res))
})
