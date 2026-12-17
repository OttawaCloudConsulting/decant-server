#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# shellcheck disable=SC2154 # lib.sh, which shellcheck reads only with -x, sets status and fails.
# audit-read.sh runs P51's live scenario and prints a transcript. A person pastes the request ID
# that an npm refusal printed and reads its decision through GET /api/v1/requests/{id}, and
# GET /api/v1/audit answers a Developer only their own events. It starts its own processes and
# stops them on exit: osv-mirror serving data/osv-mirror, one fakeupstream for
# registry.npmjs.org, and decant serve (serve.sh -fresh) with npm-public reading it. npm-public
# admits no anonymous consumer, so it requires a credential. decant's first OSV poll reads the
# mirror and so takes in the crafted MAL-DECANT-TEST-0001 for left-pad 1.3.0.
#
# dev1 and dev2 are local Developers and an1 a local Security analyst. Each signs in with a
# password into a cookie jar, and makes a pull token for npm-public with that session. npm 11.7.0
# sends dev1's or dev2's token, and starts each install from an empty cache.
#
#	scripts/slice-e2e/audit-read.sh
#
# The mirror needs go run ./scripts/osv-mirror build for npm. E2E_UP and E2E_MIRROR move the
# fakeupstream and the mirror. Secrets never print.
E2E_DIR=${E2E_DIR:-data/slice-e2e-audit-read}
E2E_GW=${E2E_GW:-127.0.0.1:19070}
E2E_API=${E2E_API:-127.0.0.1:19071}
E2E_DEBUG=${E2E_DEBUG:-127.0.0.1:19072}
export E2E_DIR E2E_GW E2E_API E2E_DEBUG
# shellcheck source=scripts/slice-e2e/lib.sh disable=SC1091
source "$(dirname "$0")/lib.sh"
# shellcheck source=scripts/slice-e2e/role-matrix.sh disable=SC1091
source scripts/slice-e2e/role-matrix.sh
UP=${E2E_UP:-127.0.0.1:19073}
MIRROR=${E2E_MIRROR:-127.0.0.1:19074}
LOCKS=scripts/slice-e2e/lockfiles
[ -f data/osv-mirror/npm/all.zip ] || { echo "missing data/osv-mirror/npm: go run ./scripts/osv-mirror build" >&2; exit 1; }

pids=()
stop_all() {
	local p
	scripts/slice-e2e/serve.sh -stop
	for p in ${pids[@]+"${pids[@]}"}; do kill "$p" 2>/dev/null || true; done
}
trap 'stop_all; [ -z "${OUT:-}" ] || rm -rf "$OUT"' EXIT
trap 'exit 130' INT TERM

go build -o bin/fakeupstream ./cmd/fakeupstream
go build -o bin/osv-mirror ./scripts/osv-mirror
bin/fakeupstream -proxy https://registry.npmjs.org -addr "$UP" -log "$E2E_DIR/upstream.log" 2> "$E2E_DIR/upstream.err" &
pids+=($!)
bin/osv-mirror serve -dir data/osv-mirror -addr "$MIRROR" > "$E2E_DIR/osv-mirror.log" 2>&1 &
pids+=($!)
for _ in $(seq 1 50); do grep -q listening "$E2E_DIR/upstream.err" && curl -s -o /dev/null "http://$MIRROR/" && break; sleep 0.1; done
scripts/slice-e2e/serve.sh -fresh -upstream "http://$UP" -osv "http://$MIRROR"
npm_setup

# npmrc NAME writes NAME's npm settings with the pull token in $E2E_DIR/token-NAME.
npmrc() {
	(umask 077 && printf 'registry=%s/%s/\n//%s/%s/:_authToken=%s\nupdate-notifier=false\ncache=%s/cache\n' \
		"$GW" "$REPO" "$E2E_GW" "$REPO" "$(token "$1")" "$NPMW" > "$NPMW/npmrc-$1")
}
project() {
	rm -rf "${NPMW:?}/${1:?}"
	mkdir -p "$NPMW/$1"
	if [ -n "${2:-}" ]; then cp "$LOCKS/$2/package.json" "$LOCKS/$2/package-lock.json" "$NPMW/$1/"; else echo '{"name":"p","version":"1.0.0"}' > "$NPMW/$1/package.json"; fi
	echo "$NPMW/$1"
}
npm_request_id() { grep -oE 'request ID [0-9a-f]{32}' "$OUT/npm.err" | head -1 | cut -d' ' -f3; }
# read_as NAME PATH sends GET $API/PATH with the session in NAME's jar, prints the command and the
# status, and keeps the status in code and the body in $OUT/body.
read_as() {
	echo "\$ curl -b <jar of $1> '$API$2'"
	code=$(curl -s -o "$OUT/body" -w '%{http_code}' -b "$(matrix_jar "$1")" "$API$2")
	echo "HTTP $code"
}
# events prints each event of the body as kind, consumer, consumer kind, package, version, and
# for an artifact event its effect, enforced, reason and finding IDs.
events() {
	jq -r '.events[] | [.kind, (.consumer.id // "-"), (.consumer.kind // "-"), (.package.name // "-"), (.version // "-")]
		+ (if .kind | startswith("artifact_") then [.decision.effect, (.decision.enforced // false), .decision.reason, (.decision.finding_ids // [] | join(","))] else [] end)
		| map(tostring) | join(" ")' "$OUT/body"
}
consumers() { jq -c '[.events[] | "\(.consumer.id // "none") \(.consumer.kind // "none")"] | unique' "$OUT/body"; }
ids() { jq -r '.events[].id' "$OUT/body" | sort; }
# requested counts decant's access log lines since the mark for the gateway path $1.
requested() { tail -n +$((mark + 1)) "$E2E_DIR/serve.log" | grep 'gateway request' | grep -c "path=$1 " || true; }
own() { db "select count(*) from audit_event where consumer_id = '$1' and consumer_kind = 2"; }

say "Setup: npm $(npm --version), fakeupstream on $UP, OSV from the mirror on $MIRROR"
echo "crafted rows: $(db "select advisory_id || ' ' || package || ' ' || versions from osv_affected where advisory_id = 'MAL-DECANT-TEST-0001'")"
check "npm-public admits no anonymous consumer" "$(api GET "/repositories/$REPO/anonymous" | jq -r .enabled)" false
for p in dev1=developer dev2=developer an1=security_analyst; do
	matrix_person "${p%=*}" "${p#*=}"
	check "${p%=*} signs in, a local ${p#*=}" "$(matrix_sign_in "${p%=*}")" 200
	(umask 077 && curl -sSf -b "$(matrix_jar "${p%=*}")" -X POST "$API/me/tokens" -d "{\"purpose\":\"pull\",\"repositories\":[\"$REPO\"]}" |
		jq -r .secret > "$E2E_DIR/token-${p%=*}")
	npmrc "${p%=*}"
done
echo "people: $(api GET /users | jq -c '[.users[] | {name, roles}]')"
echo "pull tokens: $(for p in dev1 dev2 an1; do curl -s -b "$(matrix_jar "$p")" "$API/me/tokens" | jq -c --arg p "$p" '{($p): [.tokens[] | {purpose, repositories}]}'; done | paste -sd' ' -)"

say "1. dev2 installs is-number 7.0.0 with dev2's pull token, so dev2 has events of their own"
rm -rf "$NPMW/cache"
npmin "$(project dev2-install)" dev2 install is-number@7.0.0
check "dev2's npm install succeeds" "$status" 0

say "2. dev1's npm ci of the committed left-pad lockfile, from an empty cache"
rm -rf "$NPMW/cache"
mark=$(wc -l < "$E2E_DIR/serve.log")
npmin "$(project dev1-ci left-pad)" dev1 ci
id=$(npm_request_id)
check "npm ci fails" "$([ "$status" != 0 ] && echo yes)" yes
check "npm prints the refusal with a request ID" "$(grep -cE "decant refused left-pad@1.3.0 \(malware\), request ID [0-9a-f]{32}$" "$OUT/npm.err")" 1
check "npm asked decant for the left-pad 1.3.0 tarball once" "$(requested "/$REPO/left-pad/-/left-pad-1.3.0.tgz")" 1

# The crafted record covers every version of left-pad, so the filtered packument lists none.
say "3. dev1's fresh npm install of left-pad, from an empty cache"
rm -rf "$NPMW/cache"
mark=$(wc -l < "$E2E_DIR/serve.log")
npmin "$(project dev1-install)" dev1 install left-pad
check "npm install finds no version in the filtered packument" "$(grep -c '^npm error code ENOVERSIONS$' "$OUT/npm.err")" 1
check "npm prints no request ID" "$(cat "$OUT/npm.out" "$OUT/npm.err" | grep -c 'request ID' || true)" 0
check "npm read the packument" "$( (($(requested "/$REPO/left-pad") > 0)) && echo yes)" yes
check "and never asked for a tarball" "$(requested "/$REPO/left-pad/-/left-pad-[^ ]*")" 0
check "decant recorded dev1's metadata_filtered event withholding 1.3.0" \
	"$(db "select count(*) from audit_event where consumer_id = 'dev1' and kind = 'metadata_filtered' and package = 'left-pad' and detail like '%\"1.3.0\"%'")" 1

say "4. dev1 pastes the request ID that npm printed"
read_as dev1 "/requests/$id"
events
check "dev1 reads the artifact_refused event that names dev1" "$code $(events)" "200 artifact_refused dev1 2 left-pad 1.3.0 3 true malware MAL-DECANT-TEST-0001"
check "it is the request's row in audit_event" "$(jq -r '.request_id + " " + .events[0].id' "$OUT/body")" "$id $(db "select id from audit_event where request_id = '$id'")"

say "5. dev2 and dev1's request ID"
read_as dev2 "/requests/$id"
cat "$OUT/body"
check "dev2 gets 404" "$code $(jq -r .error "$OUT/body")" "404 request \"$id\" not found"
other=$(openssl rand -hex 16)
read_as dev2 "/requests/$other"
check "the 404 of an unknown request ID, word for word" "$code $(jq -r .error "$OUT/body" | sed "s/$other/$id/")" "404 request \"$id\" not found"

say "6. dev2's page with account=dev1"
read_as dev2 "/audit?account=dev1&count=true"
events
mine=$(ids)
check "it lists only dev2's events" "$code $(consumers)" '200 ["dev2 2"]'
check "all of them: count and page equal dev2's rows of consumer kind 2" "$(jq -r '"\(.count) \(.events | length)"' "$OUT/body")" "$(own dev2) $(own dev2)"
read_as dev2 "/audit"
check "the same events as dev2's own page" "$(ids)" "$mine"
dev2_request=$(jq -r '[.events[] | select(.kind == "artifact_served")][0].request_id' "$OUT/body")

say "7. an1 reads both developers' requests and pages"
read_as an1 "/requests/$id"
check "dev1's request" "$code $(events)" "200 artifact_refused dev1 2 left-pad 1.3.0 3 true malware MAL-DECANT-TEST-0001"
read_as an1 "/requests/$dev2_request"
events
check "dev2's request" "$code $(consumers)" '200 ["dev2 2"]'
for p in dev1 dev2; do
	read_as an1 "/audit?account=$p&count=true"
	check "$p's page lists only $p's events" "$code $(consumers)" "200 [\"$p 2\"]"
	check "all $(own "$p") of them" "$(jq -r '"\(.count) \(.events | length)"' "$OUT/body")" "$(own "$p") $(own "$p")"
done
read_as an1 "/audit?limit=1000"
echo "consumers on an1's page with no filter: $(consumers)"
check "it lists both developers' events and control-plane events" \
	"$(jq -r '[.events[] | .consumer.id // "control-plane"] | (index("dev1") != null) and (index("dev2") != null) and (index("control-plane") != null)' "$OUT/body")" true
check "every event in the table, $(db "select count(*) from audit_event"), newest recorded first" \
	"$(jq -r '"\(.events | length) \([.events[].id] == ([.events[].id] | sort | reverse))"' "$OUT/body")" "$(db "select count(*) from audit_event") true"

say "Result: $fails failed checks"
[ "$fails" = 0 ]
