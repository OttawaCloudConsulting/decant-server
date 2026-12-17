// SPDX-License-Identifier: AGPL-3.0-or-later

import { readFileSync } from 'node:fs';

const ALLOWED = new Set(['MIT', 'BSD-2-Clause', 'BSD-3-Clause', 'Apache-2.0', 'ISC', 'Unlicense', 'CC0-1.0']);
const file = process.argv[2] ?? new URL('./package-lock.json', import.meta.url);
const { packages } = JSON.parse(readFileSync(file, 'utf8'));
if (typeof packages !== 'object' || packages === null) {
  console.error(`${file}: no "packages" map, so it is not a lockfile of version 2 or 3`);
  process.exit(1);
}
const entries = Object.entries(packages).filter(([path]) => path !== '');
const bad = entries.filter(([, e]) => !ALLOWED.has(e.license))
  .map(([path, e]) => `${path} ${e.version} ${e.license ?? 'NO LICENCE FIELD'}`);
// build.mjs bundles with legalComments: 'none', which is safe only while nothing from the
// lockfile reaches the bundle. A runtime dependency would ship with its licence notice stripped.
const runtime = entries.filter(([, e]) => e.dev !== true).map(([path, e]) => `${path} ${e.version}`);
if (bad.length > 0) console.error(`licences not allowed:\n${bad.join('\n')}`);
if (runtime.length > 0) {
  console.error(`runtime dependencies not allowed (the console bundle drops licence comments):\n${runtime.join('\n')}`);
}
if (bad.length > 0 || runtime.length > 0) process.exit(1);
console.log(`${entries.length} lockfile entries, all allowed`);
