// SPDX-License-Identifier: AGPL-3.0-or-later

import { once } from 'node:events';
import { readFileSync } from 'node:fs';
import { createServer, request } from 'node:http';
import { createRequire } from 'node:module';
import { join } from 'node:path';

const [origin, fixture] = process.argv.slice(2);
if (!origin || !fixture) {
  console.error('usage: node scripts/slice-e2e/ui-csrf.mjs <decant-origin> <fixture-dir>');
  process.exit(2);
}
const { chromium } = createRequire(new URL('../../web/package.json', import.meta.url))('playwright-core');
function credentials(name) {
  const password = readFileSync(join(fixture, `password-${name}`), 'utf8').trim();
  return { name, password };
}
const misses = [];
const check = (what, ok, got) => {
  console.log(ok ? `ok: ${what}` : `FAIL: ${what}: got ${got}`);
  if (!ok) misses.push(what);
};

const direct = origin.replace('//localhost:', '//127.0.0.1:');
function call(method, path, body, cookie) {
  return new Promise((resolve, reject) => {
    const headers = { 'Content-Type': 'application/json', ...(cookie ? { Cookie: cookie } : {}) };
    const req = request(`${direct}/api/v1${path}`, { method, headers }, (res) => {
      let text = '';
      res.setEncoding('utf8');
      res.on('data', (chunk) => { text += chunk; });
      res.on('end', () => resolve({
        status: res.statusCode,
        body: text ? JSON.parse(text) : null,
        cookie: (res.headers['set-cookie'] ?? []).map((c) => c.split(';')[0]).find((c) => c.startsWith('__Host-decant_session=')),
      }));
    });
    req.on('error', reject);
    req.end(body === undefined ? undefined : JSON.stringify(body));
  });
}
const dev = await call('POST', '/sign-in', credentials('dev1'));
check('dev1 signs in', dev.status === 200 && dev.cookie !== undefined, dev.status);
let asked = 0;
async function ask() {
  asked += 1;
  const r = await call('POST', '/exceptions', {
    repository: 'npm-public', package: `csrf-probe-${asked}`, versions: ['1.0.0'], reason: 'ui-csrf.mjs', expires_in: '1h',
  }, dev.cookie);
  if (r.status !== 201) throw new Error(`dev1 asking for an exception: ${r.status} ${JSON.stringify(r.body)}`);
  return r.body.id;
}
const state = async (id) => (await call('GET', `/exceptions/${id}`, undefined, dev.cookie)).body.state;

const cases = {
  'fetch-approve': {
    path: (id) => `/api/v1/exceptions/${id}/approve`,
    page: (url) => `<script>fetch(${JSON.stringify(url)}, {method: 'POST', mode: 'no-cors', credentials: 'include'})</script>`,
  },
  'form-approve': {
    path: (id) => `/api/v1/exceptions/${id}/approve`,
    page: (url) => `<form method="post" action="${url}"></form><script>document.forms[0].submit()</script>`,
  },
  'form-textplain-deny': {
    path: (id) => `/api/v1/exceptions/${id}/deny`,
    page: (url) => `<form method="post" enctype="text/plain" action="${url}"><input name='{"reason":"csrf' value='"}'></form>` +
      '<script>document.forms[0].submit()</script>',
  },
  'fetch-textplain-token': {
    path: () => '/api/v1/me/tokens',
    page: (url) => `<script>fetch(${JSON.stringify(url)}, {method: 'POST', mode: 'no-cors', credentials: 'include', ` +
      `headers: {'Content-Type': 'text/plain'}, body: '{"purpose":"api"}'})</script>`,
  },
};

let html = '';
const attacker = createServer((_, res) => {
  res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
  res.end(`<!doctype html><body>${html}</body>`);
}).listen(0, '127.0.0.1');
await once(attacker, 'listening');
const port = attacker.address().port;
const browser = await chromium.launch({ channel: 'chrome', headless: true });
try {
  const context = await browser.newContext();
  const home = await context.newPage();
  const attack = await context.newPage();
  await home.goto(`${origin}/`);
  const signIn = await home.evaluate(async (user) => (await fetch('/api/v1/sign-in', {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(user),
  })).status, credentials('an1'));
  check('an1 signs in from decant\'s origin', signIn === 200, signIn);
  const me = await home.evaluate(async () => {
    const r = await fetch('/api/v1/me');
    return { status: r.status, body: await r.json() };
  });
  check('GET /api/v1/me answers as an1, a Security analyst',
    me.status === 200 && me.body.name === 'an1' && me.body.roles.includes('security_analyst'), JSON.stringify(me));
  const tokens = () => home.evaluate(async () => (await (await fetch('/api/v1/me/tokens')).json()).tokens.length);

  // Playwright's request.allHeaders() leaves out Cookie and Sec-Fetch-Site for a no-cors fetch, so
  // the headers each POST carried come from Chrome's own network events instead.
  const cdp = await context.newCDPSession(attack);
  await cdp.send('Network.enable');
  const posts = [];
  const wire = new Map();
  cdp.on('Network.requestWillBeSent', ({ requestId, request: r }) => {
    if (r.method === 'POST') posts.push({ requestId, url: r.url });
  });
  cdp.on('Network.requestWillBeSentExtraInfo', ({ requestId, headers }) => {
    wire.set(requestId, Object.fromEntries(Object.entries(headers).map(([k, v]) => [k.toLowerCase(), v])));
  });
  const sentHeaders = async (url) => {
    for (let tries = 0; tries < 40; tries += 1) {
      const post = posts.findLast((p) => p.url === url);
      if (post && wire.has(post.requestId)) return wire.get(post.requestId);
      await new Promise((ok) => setTimeout(ok, 50));
    }
    return {};
  };

  const rows = [];
  // Chrome withholds the Lax cookie for 127.0.0.1. Another port on localhost is
  // same-site, so Chrome sends the cookie and only the origin check stands.
  for (const site of [`http://127.0.0.1:${port}`, `http://localhost:${port}`]) {
    const kind = site.includes('localhost') ? 'same-site' : 'cross-site';
    for (const [name, c] of Object.entries(cases)) {
      const id = name.includes('token') ? null : await ask();
      const before = id ? await state(id) : await tokens();
      const target = origin + c.path(id);
      html = c.page(target);
      const forged = attack.waitForResponse((r) => r.url() === target && r.request().method() === 'POST', { timeout: 10_000 });
      await attack.goto(`${site}/${name}`);
      const res = await forged;
      const sent = await sentHeaders(target);
      const after = id ? await state(id) : await tokens();
      const row = {
        attacker: kind, case: name, status: res.status(), secFetchSite: sent['sec-fetch-site'],
        cookieSent: /__Host-decant_session=/.test(sent.cookie ?? ''), contentType: sent['content-type'],
        body: await res.text().catch(() => '(opaque)'), before, after,
      };
      rows.push(row);
      check(`${kind} ${name}: refused with 403`, row.status === 403, row.status);
      check(`${kind} ${name}: ${id ? 'the exception' : 'an1\'s token count'} is unchanged`, after === before, `${before} then ${after}`);
      if (kind === 'same-site') check(`same-site ${name}: Chrome sent the session cookie`, row.cookieSent, row.cookieSent);
    }
  }
  console.table(rows);

  const id = await ask();
  const control = await home.evaluate(async (path) => (await fetch(path, { method: 'POST' })).status, `/api/v1/exceptions/${id}/approve`);
  const approved = await state(id);
  check('control: an1 approves from decant\'s own origin', control === 200 && approved === 'approved', `${control}, ${approved}`);
  console.log(JSON.stringify({ forged: rows, control: { status: control, state: approved } }));
} finally {
  await browser.close();
  attacker.close();
}
if (misses.length > 0) {
  console.error(`ui-csrf.mjs: ${misses.length} checks failed`);
  process.exit(1);
}
console.log('ui-csrf.mjs: every forged POST was refused');
