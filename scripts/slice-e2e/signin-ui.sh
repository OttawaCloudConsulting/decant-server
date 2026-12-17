#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
E2E_DIR=${E2E_DIR:-data/slice-e2e-signin-ui}
E2E_API=${E2E_API:-127.0.0.1:19301}
E2E_GW=${E2E_GW:-127.0.0.1:19300}
E2E_DEBUG=${E2E_DEBUG:-127.0.0.1:19302}
export E2E_DIR E2E_API E2E_GW E2E_DEBUG
# shellcheck source=scripts/slice-e2e/dex.sh disable=SC1091
source "$(dirname "$0")/dex.sh"
# shellcheck source=scripts/slice-e2e/role-matrix.sh disable=SC1091
source scripts/slice-e2e/role-matrix.sh
[ -f data/osv-mirror/npm/all.zip ] || { echo "missing npm mirror: go run ./scripts/osv-mirror build -ecosystem npm" >&2; exit 1; }
fails=0
mirror=${E2E_MIRROR:-127.0.0.1:19303}
umask 077
tmp=$(mktemp -d "$E2E_DIR/signin.XXXXXX")
cleanup() {
	scripts/slice-e2e/serve.sh -stop
	if [ -n "${mirror_pid:-}" ]; then kill "$mirror_pid" 2>/dev/null || true; fi
	dex_stop_all
	rm -rf "$tmp"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

go build -o bin/decant ./cmd/decant
go build -o bin/osv-mirror ./scripts/osv-mirror
jq -n --arg api "$E2E_API" --arg gw "$E2E_GW" --arg path "$tmp" '{
	listen: {api:$api,gateway:$gw}, database: ($path+"/empty.db"), blob_dir: ($path+"/blobs"),
	repositories: [{id:"npm-public",ecosystem:"npm",upstream:"https://registry.npmjs.org"}],
	osv:{base_url:"http://127.0.0.1:9",poll_interval:"1h"}
}' > "$tmp/config.json"
DECANT_BOOTSTRAP_TOKEN=$(openssl rand -hex 32) bin/decant serve -config "$tmp/config.json" 2>"$tmp/serve.log" &
echo $! > "$E2E_DIR/decant.pid"
for _ in $(seq 100); do curl -sf "$API/sign-in-options" >/dev/null && break; sleep 0.1; done
check "initial bootstrap" "$(curl -fsS "$API/sign-in-options" | jq .bootstrap_open)" true
check "before sync" "$(curl -fsS "$API/health" | jq -c .ecosystems.npm)" '{"state":"unavailable"}'
scripts/slice-e2e/serve.sh -stop

bin/osv-mirror serve -dir data/osv-mirror -addr "$mirror" >"$tmp/osv.log" 2>&1 &
mirror_pid=$!
dex_start dex1 "${E2E_DEX1_PORT:-5631}" "$API/auth/dex1/callback" alice bob:ops
providers=$(dex_provider dex1 '{"default_role":"developer","roles_claim":"groups","role_map":{"ops":"security_analyst"}}' | jq -cs .)
E2E_OSV_DB="$tmp/empty.db" scripts/slice-e2e/serve.sh -fresh -osv "http://$mirror" -providers "$providers"
check "options after bootstrap" "$(curl -fsS "$API/sign-in-options" | jq -cS .)" '{"bootstrap_open":false,"local":"all","providers":[{"available":true,"id":"dex1"}]}'
check "health shows only feed status" "$(curl -fsS "$API/health" | jq '.status=="ok" and (.ecosystems.npm | .state=="complete" and (keys==["age","as_of","state"]))')" true

jar=$tmp/alice
redirect() {
	curl -sS -c "$jar" -b "$jar" -o /dev/null -w '%{redirect_url}' "$@"
}
form=$(curl -sSf -c "$jar" -b "$jar" -L -o /dev/null -w '%{url_effective}' "$API/auth/dex1/start?next=/requests/01a2")
cb=$(redirect --data-urlencode "login=alice@example.com" --data-urlencode "password@$E2E_DIR/dex-dex1/password-alice" "$form")
for _ in $(seq 5); do
	[[ $cb == "$API/auth/dex1/callback?"* ]] && break
	cb=$(redirect "$cb")
done
[[ $cb == "$API/auth/dex1/callback?"* ]] || exit 1
cp "$jar" "$tmp/replay"
callback() {
	local result
	result=$(curl -sS -b "$1" -c "$1" -o /dev/null -w '%{http_code} %{redirect_url}' "$cb")
	check "callback $2" "$result" "302 http://$E2E_API$2"
}
callback "$tmp/missing" '/sign-in?error=unknown_state'
callback "$jar" /requests/01a2
check "session established" "$(curl -fsS -b "$jar" "$API/me" | jq -r .name)" dex1:alice
callback "$tmp/replay" '/sign-in?error=exchange_failed'
# A callback without the sign-in cookie records nothing: any page can make a browser send one.
check "no failure for a callback without the cookie" "$(db "select count(*) from audit_event where kind='sign_in_failed' and detail ->> 'reason'='unknown_state'")" 0
check "one failure for exchange_failed" "$(db "select count(*) from audit_event where kind='sign_in_failed' and detail ->> 'reason'='exchange_failed'")" 1
for path in "$tmp/missing" "$tmp/replay"; do
	check "no session on failure" "$(curl -sS -o /dev/null -w '%{http_code}' -b "$path" "$API/me")" 401
done
matrix_people
for who in dex1:alice dex1:bob; do check "$who signed in" "$(matrix_sign_in "$who")" 200; done
role_matrix none api p-none=none p-viewer=viewer p-developer=developer p-security-analyst=security_analyst \
	p-policy-admin=policy_admin p-admin=admin dex1:alice=developer dex1:bob=security_analyst
say "Result: $fails failed checks"
[ "$fails" = 0 ]
