// SPDX-License-Identifier: AGPL-3.0-or-later

import { after, test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const script = fileURLToPath(new URL('../licences.mjs', import.meta.url));
const dir = mkdtempSync(join(tmpdir(), 'licences-'));
after(() => rmSync(dir, { recursive: true, force: true }));

const licences = (...args: string[]) => spawnSync(process.execPath, [script, ...args], { encoding: 'utf8' });

function lockfile(name: string, entries: Record<string, object>): string {
  const path = join(dir, `${name}.json`);
  const packages = { '': { name: 'fixture' }, 'node_modules/ok': { version: '1.0.0', license: 'MIT', dev: true }, ...entries };
  writeFileSync(path, JSON.stringify({ name: 'fixture', lockfileVersion: 3, packages }));
  return path;
}

test('the committed lockfile passes', () => {
  const r = licences();
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.stdout, /^\d+ lockfile entries, all allowed\n$/);
});

test('an MPL-2.0 entry on another platform fails, and the output names it', () => {
  const r = licences(lockfile('mpl', {
    'node_modules/lightningcss-linux-x64-gnu': { version: '1.33.0', license: 'MPL-2.0', dev: true, optional: true, os: ['linux'] },
  }));
  assert.equal(r.status, 1);
  assert.equal(r.stderr, 'licences not allowed:\nnode_modules/lightningcss-linux-x64-gnu 1.33.0 MPL-2.0\n');
});

test('an entry with no licence field fails', () => {
  const r = licences(lockfile('missing', { 'node_modules/nolicence': { version: '2.0.0', dev: true } }));
  assert.equal(r.status, 1);
  assert.equal(r.stderr, 'licences not allowed:\nnode_modules/nolicence 2.0.0 NO LICENCE FIELD\n');
});

test('a runtime entry fails even with an allowed licence, because the bundle would drop its notice', () => {
  const r = licences(lockfile('runtime', { 'node_modules/left-pad': { version: '1.3.0', license: 'MIT' } }));
  assert.equal(r.status, 1);
  assert.equal(r.stderr, 'runtime dependencies not allowed (the console bundle drops licence comments):\nnode_modules/left-pad 1.3.0\n');
});
