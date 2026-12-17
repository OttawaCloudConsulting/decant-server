#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
set -euo pipefail
cd "$(dirname "$0")/../.."
[ -f web/node_modules/playwright-core/package.json ] || { echo "ui-smoke.sh: run npm ci --ignore-scripts in web/ first" >&2; exit 1; }
dir=$(mktemp -d "${TMPDIR:-/tmp}/ui-smoke.XXXXXX")
pid=""
cleanup() {
	local status=$?
	if [ -n "$pid" ]; then
		kill "$pid" 2>/dev/null || true
		wait "$pid" 2>/dev/null || true
	fi
	if [ "$status" != 0 ] && [ -f "$dir/serve.log" ]; then
		echo "ui-smoke.sh: failed; the end of decant's log:" >&2
		tail -20 "$dir/serve.log" >&2
	fi
	rm -rf "$dir"
}
trap cleanup EXIT

ports=$(node -e '
const net = require("node:net");
const servers = [0, 1].map(() => net.createServer().listen(0, "127.0.0.1"));
Promise.all(servers.map((s) => new Promise((ok) => s.on("listening", ok)))).then(() => {
	console.log(servers.map((s) => s.address().port).join(" "));
	servers.forEach((s) => s.close());
});')
read -r api_port gw_port <<<"$ports"
api=http://127.0.0.1:$api_port/api/v1
jq -n --arg api "127.0.0.1:$api_port" --arg gw "127.0.0.1:$gw_port" --arg dir "$dir" '{
	listen: {api: $api, gateway: $gw},
	database: ($dir + "/decant.db"),
	blob_dir: ($dir + "/blobs"),
	repositories: [{id: "npm-public", ecosystem: "npm", upstream: "http://127.0.0.1:9"}],
	osv: {base_url: "http://127.0.0.1:9", poll_interval: "1h"}
}' > "$dir/config.json"
go build -o "$dir/decant" ./cmd/decant
for secret in bootstrap-token password-admin password-an1 password-dev1; do
	(umask 077 && openssl rand -hex 32 > "$dir/$secret")
done
DECANT_BOOTSTRAP_TOKEN=$(cat "$dir/bootstrap-token") "$dir/decant" serve -config "$dir/config.json" 2> "$dir/serve.log" &
pid=$!
for _ in $(seq 1 100); do
	[ "$(curl -s -o /dev/null -w '%{http_code}' "$api/me")" = 401 ] && break
	kill -0 "$pid" 2>/dev/null || exit 1
	sleep 0.1
done
[ "$(curl -s -o /dev/null -w '%{http_code}' "$api/me")" = 401 ] || { echo "ui-smoke.sh: the API did not answer within 10 s" >&2; exit 1; }

jq -n --rawfile t "$dir/bootstrap-token" --rawfile p "$dir/password-admin" \
	'{token: ($t | rtrimstr("\n")), name: "smoke-admin", password: ($p | rtrimstr("\n"))}' |
	curl -sSf -o /dev/null -X POST "$api/bootstrap" -d @-
jq -n --rawfile p "$dir/password-admin" '{name: "smoke-admin", password: ($p | rtrimstr("\n"))}' |
	curl -sSf -o /dev/null -c "$dir/admin.jar" -X POST "$api/sign-in" -d @-
as_admin() { curl -sSf -o /dev/null -b "$dir/admin.jar" "$@"; }
for account in an1:security_analyst dev1:developer; do
	name=${account%%:*} role=${account#*:}
	as_admin -X POST "$api/users" -d "{\"name\": \"$name\"}"
	as_admin -X PATCH "$api/users/$name" -d "{\"roles\": [\"$role\"]}"
	jq -n --rawfile p "$dir/password-$name" '{password: ($p | rtrimstr("\n"))}' | as_admin -X PUT "$api/users/$name/password" -d @-
done
echo "decant serve is up on a new database: http://localhost:$api_port, accounts an1 (security_analyst) and dev1 (developer)"

printf '\n## the UI in Chrome\n'
ORIGIN=http://localhost:$api_port node --input-type=module <<'JS'
import { createRequire } from 'node:module';
const { chromium } = createRequire(`${process.cwd()}/web/package.json`)('playwright-core');
const origin = process.env.ORIGIN;
const csp = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; " +
  "font-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";
const hostile = '<img src=x onerror=window.__xss=1><script>window.__xss=2</script>';
let misses = 0;
const check = (what, ok, got) => {
  console.log(ok ? `ok: ${what}` : `FAIL: ${what}: got ${JSON.stringify(got)}`);
  if (!ok) misses += 1;
};
const browser = await chromium.launch({ channel: 'chrome', headless: true });
try {
  const page = await browser.newPage();
  const errors = [];
  page.on('console', (m) => {
    if (m.type() !== 'error') return;
    if (m.location().url === origin + '/api/v1/me' && /status of 401/.test(m.text())) return;
    errors.push(m.text());
  });
  page.on('pageerror', (e) => errors.push(String(e)));
  await page.addInitScript(() => {
    window.__csp = [];
    document.addEventListener('securitypolicyviolation', (e) => window.__csp.push(`${e.violatedDirective} ${e.blockedURI}`));
  });
  for (const path of ['/', `/requests/${encodeURIComponent(hostile)}`]) {
    const res = await page.goto(origin + path);
    await page.locator('main h1').waitFor();
    const headers = await res.allHeaders();
    const seen = await page.evaluate(() => ({
      csp: window.__csp, xss: window.__xss ?? null, text: document.querySelector('main').textContent,
      injected: document.querySelectorAll('img, svg, script:not([src])').length,
    }));
    check(`GET ${path}: 200 under the Content-Security-Policy`, res.status() === 200 && headers['content-security-policy'] === csp,
      [res.status(), headers['content-security-policy']]);
    check(`GET ${path}: the page's script ran`, seen.text.includes('Sign in to Decant'), seen.text);
    check(`GET ${path}: no Content-Security-Policy violation`, seen.csp.length === 0, seen.csp);
    if (path !== '/') {
      check(`GET ${path}: the sign-in page preserves the deep link without rendering the markup`,
        new URL(page.url()).searchParams.get('next') === path && !seen.text.includes(hostile) &&
        seen.injected === 0 && seen.xss === null, seen);
    }
  }
  check('no unexpected console or page errors', errors.length === 0, errors);
  const inline = await page.evaluate(async () => {
    const s = document.createElement('script');
    s.textContent = 'window.__inline = 1';
    document.head.append(s);
    await new Promise((ok) => setTimeout(ok, 100));
    return { ran: window.__inline ?? null, csp: window.__csp };
  });
  check('an inline script that the page adds is blocked and reported', inline.ran === null && inline.csp.some((v) => v.startsWith('script-src')), inline);
} finally {
  await browser.close();
}
process.exit(misses === 0 ? 0 : 1);
JS

printf '\n## forged cross-origin POSTs in Chrome\n'
node scripts/slice-e2e/ui-csrf.mjs "http://localhost:$api_port" "$dir"
echo "ui-smoke.sh: passed"
