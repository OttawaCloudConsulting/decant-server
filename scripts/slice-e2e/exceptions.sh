#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# shellcheck disable=SC2154 # lib.sh, which shellcheck reads only with -x, sets status and fails.
# exceptions.sh runs P52's live scenario, decision 4 of the sixth slice, and prints a transcript.
# dev1 and dev2 are local Developers and an1 a local Security analyst. Each signs in with a
# password into a cookie jar and makes a pull token for npm-public, which admits no anonymous
# consumer, so it requires a credential. npm 11.7.0 sends dev1's or dev2's token and starts each
# install from an empty cache. lodash 4.17.20 has a high advisory in the OSV mirror, so the default
# thresholds block it for everyone as severity_high.
#
#	scripts/slice-e2e/exceptions.sh
#
# dev1 asks for an exception for lodash 4.17.20 with a 1-minute lifetime, and an1 approves it.
# dev1's next install gets the version and dev2's still fails. After the minute, dev1's install
# fails again, and the policy generation has not moved. A second exception, approved and then
# revoked by an1, fails dev1's next install. an1's approval of an1's own request gets 403, and a
# request for the crafted left-pad 1.3.0 gets 400 that names malware. At the end an1 revokes the
# expired exception, which deletes its rule, so the script leaves no exception's rule behind.
#
# With E2E_FROM set to a revision, such as P51's merge 2b0e7ad, that revision's decant serve writes
# the database first, as a copy of it that git archive makes builds it: it bootstraps, and makes
# the people and their tokens. This checkout's decant serve then takes the database over, so
# policy migrations 2 and 3 run at its startup, and the sessions and tokens made before carry on.
#
# It starts its own processes and stops them on exit: osv-mirror serving data/osv-mirror, one
# fakeupstream for registry.npmjs.org, and decant serve. decant's first OSV poll reads the mirror,
# which also holds the crafted MAL-DECANT-TEST-0001 for left-pad 1.3.0. The mirror needs
# go run ./scripts/osv-mirror build for npm, and serve.sh needs E2E_OSV_DB (default
# data/osv/live.db). E2E_UP and E2E_MIRROR move the fakeupstream and the mirror. Secrets never
# print.
E2E_DIR=${E2E_DIR:-data/slice-e2e-exceptions}
E2E_GW=${E2E_GW:-127.0.0.1:19090}
E2E_API=${E2E_API:-127.0.0.1:19091}
E2E_DEBUG=${E2E_DEBUG:-127.0.0.1:19092}
export E2E_DIR E2E_GW E2E_API E2E_DEBUG
# shellcheck source=scripts/slice-e2e/lib.sh disable=SC1091
source "$(dirname "$0")/lib.sh"
# shellcheck source=scripts/slice-e2e/role-matrix.sh disable=SC1091
source scripts/slice-e2e/role-matrix.sh
# shellcheck source=scripts/slice-e2e/phase3-lib.sh disable=SC1091
source scripts/slice-e2e/phase3-lib.sh
# The copy of E2E_FROM runs serve.sh from its own directory, so the paths it shares with this
# script are absolute.
E2E_DIR=$(cd "$E2E_DIR" && pwd)
E2E_OSV_DB=${E2E_OSV_DB:-$PWD/data/osv/live.db}
export E2E_DIR E2E_OSV_DB
UP=${E2E_UP:-127.0.0.1:19093}
MIRROR=${E2E_MIRROR:-127.0.0.1:19094}
FROM=${E2E_FROM:-}
[ -f data/osv-mirror/npm/all.zip ] || { echo "missing data/osv-mirror/npm: go run ./scripts/osv-mirror build" >&2; exit 1; }
[ -f "$E2E_OSV_DB" ] || { echo "missing $E2E_OSV_DB" >&2; exit 1; }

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
policy_version() { db "select version from schema_version where owner = 'policy'"; }
if [ -n "$FROM" ]; then
	rm -rf "$E2E_DIR/from"
	mkdir -p "$E2E_DIR/from"
	git archive "$FROM" | tar -x -C "$E2E_DIR/from"
	"$E2E_DIR/from/scripts/slice-e2e/serve.sh" -fresh -upstream "http://$UP" -osv "http://$MIRROR"
else
	scripts/slice-e2e/serve.sh -fresh -upstream "http://$UP" -osv "http://$MIRROR"
fi
npm_setup

# npmrc NAME writes NAME's npm settings with the pull token in $E2E_DIR/token-NAME.
npmrc() {
	(umask 077 && printf 'registry=%s/%s/\n//%s/%s/:_authToken=%s\nupdate-notifier=false\ncache=%s/cache\n' \
		"$GW" "$REPO" "$E2E_GW" "$REPO" "$(token "$1")" "$NPMW" > "$NPMW/npmrc-$1")
}
# install NAME installs lodash@4.17.20 with NAME's token into a new project, from an empty cache,
# and prints the version that it installed, or none.
install() {
	local dir=$NPMW/$1-$((++installs))
	rm -rf "$NPMW/cache" "$dir"
	mkdir -p "$dir"
	echo '{"name":"p","version":"1.0.0"}' > "$dir/package.json"
	npmin "$dir" "$1" install lodash@4.17.20
	installed=$(jq -r '.version' "$dir/node_modules/lodash/package.json" 2>/dev/null || echo none)
	echo "installed: $installed"
}
installs=0
generation() { curl -s -b "$(matrix_jar an1)" "$API/rules" | jq -r .generation; }
verdict() {
	curl -s -b "$(matrix_jar an1)" "$API/explain?account=$1&package=lodash&version=4.17.20&repository=$REPO" |
		jq -r '.decisions[0] | "\(.effect) \(.reason)"'
}
events() { db "select kind || ' ' || actor from audit_event where kind like 'exception_%' order by id" | paste -sd, -; }
LODASH='{"repository":"npm-public","package":"lodash","versions":["4.17.20"],"reason":"the 4.17.21 upgrade is not tested yet","expires_in":"1m"}'

say "Setup: npm $(npm --version), fakeupstream on $UP, OSV from the mirror on $MIRROR${FROM:+, the database written by the decant serve of $FROM}"
check "npm-public admits no anonymous consumer" "$(api GET "/repositories/$REPO/anonymous" | jq -r .enabled)" false
for p in dev1=developer dev2=developer an1=security_analyst; do
	matrix_person "${p%=*}" "${p#*=}"
	check "${p%=*} signs in, a local ${p#*=}" "$(matrix_sign_in "${p%=*}")" 200
	(umask 077 && curl -sSf -b "$(matrix_jar "${p%=*}")" -X POST "$API/me/tokens" -d "{\"purpose\":\"pull\",\"repositories\":[\"$REPO\"]}" |
		jq -r .secret > "$E2E_DIR/token-${p%=*}")
	npmrc "${p%=*}"
done
echo "people: $(api GET /users | jq -c '[.users[] | {name, roles}]')"
if [ -n "$FROM" ]; then
	say "0. The upgrade: $FROM's decant serve wrote the database, and this checkout's takes it over"
	check "policy's schema is at version 1, as $FROM wrote it" "$(policy_version)" 1
	scripts/slice-e2e/serve.sh -stop
	scripts/slice-e2e/serve.sh -upstream "http://$UP" -osv "http://$MIRROR"
	check "policy migrations 2 and 3 ran at startup" "$(policy_version)" 3
	check "policy_exception exists and is empty" "$(db "select count(*) from policy_exception")" 0
	check "an1's session from before the upgrade still reads me" "$(curl -s -b "$(matrix_jar an1)" "$API/me" | jq -r .name)" an1
fi
echo "lodash 4.17.20's findings: $(curl -s -b "$(matrix_jar an1)" "$API/explain?account=dev1&package=lodash&version=4.17.20&repository=$REPO" |
	jq -r '[.decisions[0].findings[] | "\(.id) \(.severity)"] | join(", ")')"
check "lodash 4.17.20 is blocked by severity_high for dev1" "$(verdict dev1)" "block severity_high"
check "and for dev2" "$(verdict dev2)" "block severity_high"

say "1. dev1's npm install lodash@4.17.20, from an empty cache"
install dev1
check "npm fails" "$([ "$status" != 0 ] && echo yes)" yes
check "and installs nothing" "$installed" none

say "2. dev1 asks for an exception with a 1-minute lifetime, and an1 approves it"
as dev1 POST /exceptions "$LODASH"
first=$(field id)
check "dev1's request is requested" "$code $(field requester) $(field state) $(field expires_in)" "201 dev1 requested 1m0s"
gen0=$(generation)
as an1 POST "/exceptions/$first/approve"
rule=$(field rule)
expires=$(field expires_at)
check "an1's approval" "$code $(field state) $(field decided_by)" "200 approved an1"
gen1=$(generation)
check "approval moved the policy generation by one" "$gen1" "$((gen0 + 1))"
echo "the exception's rule: $(curl -s -b "$(matrix_jar an1)" "$API/rules" | jq -c --arg r "$rule" '.rules[] | select(.id == $r) | {scope, target, action, origin, expires}')"
check "explain allows it for dev1 by the exception's rule" "$(verdict dev1)" "allow rule_allow"
check "and still blocks it for dev2" "$(verdict dev2)" "block severity_high"

say "3. dev1's and dev2's next installs"
install dev1
check "dev1's install gets lodash 4.17.20" "$status $installed" "0 4.17.20"
install dev2
check "dev2's install still fails" "$([ "$status" != 0 ] && echo yes) $installed" "yes none"

say "4. After the minute"
expire_wait "$expires"
as dev1 "GET" "/exceptions/$first"
check "dev1 reads it as expired" "$code $(field state)" "200 expired"
install dev1
check "dev1's install fails again" "$([ "$status" != 0 ] && echo yes) $installed" "yes none"
check "the policy generation did not move in between" "$(generation)" "$gen1"
code=$(curl -s -o "$OUT/body" -w '%{http_code}' -X DELETE -H "Authorization: Bearer $(cat "$E2E_DIR/admin-token")" "$API/rules/$rule")
echo "\$ curl -X DELETE $API/rules/$rule # e2e-admin's api token"
echo "HTTP $code $(cat "$OUT/body")"
check "an Admin's DELETE of the expired exception's rule gets 409 that names the exception" \
	"$code $(jq -r .error "$OUT/body" | grep -c "exception $first")" "409 1"

say "5. A second exception, approved and then revoked by an1"
as dev1 POST /exceptions "${LODASH/\"1m\"/\"1h\"}"
second=$(field id)
check "dev1's second request" "$code $(field state) $(field expires_in)" "201 requested 1h0m0s"
as an1 POST "/exceptions/$second/approve"
check "an1 approves it" "$code $(field state)" "200 approved"
install dev1
check "dev1's install gets lodash 4.17.20" "$status $installed" "0 4.17.20"
as an1 POST "/exceptions/$second/revoke" '{"reason":"4.17.21 is tested now"}'
check "an1 revokes it" "$code $(field state)" "200 revoked"
check "revocation moved the policy generation by one" "$(generation)" "$((gen1 + 2))"
install dev1
check "dev1's next install fails" "$([ "$status" != 0 ] && echo yes) $installed" "yes none"

say "6. an1 approves an1's own request, and dev1 asks for the crafted left-pad 1.3.0"
as an1 POST /exceptions "$LODASH"
own=$(field id)
check "an1's request" "$code $(field state)" "201 requested"
as an1 POST "/exceptions/$own/approve"
check "an1's approval of an1's own request gets 403" "$code" 403
as an1 GET "/exceptions/$own"
check "and it is still requested" "$(field state)" requested
as dev1 POST /exceptions '{"repository":"npm-public","package":"left-pad","versions":["1.3.0"],"reason":"x"}'
check "the request for left-pad 1.3.0 gets 400 that names malware" "$code $(jq -r .error "$OUT/body" | grep -c 'left-pad 1.3.0 cannot have an exception: malware (MAL-DECANT-TEST-0001)')" "400 1"

say "7. What each person reads, and the events"
as dev1 GET /exceptions
check "dev1 lists dev1's two exceptions" "$(jq -r '[.exceptions[] | "\(.requester) \(.state)"] | join(", ")' "$OUT/body")" "dev1 revoked, dev1 expired"
as dev2 GET "/exceptions/$first"
check "dev2 gets 404 for dev1's exception" "$code $(jq -r .error "$OUT/body")" "404 exception \"$first\" not found"
as an1 GET /exceptions
check "an1 lists all three" "$(jq -r '[.exceptions[] | "\(.requester) \(.state)"] | join(", ")' "$OUT/body")" "an1 requested, dev1 revoked, dev1 expired"
echo "events: $(events)"
check "the exception events, oldest first" "$(events)" \
	"exception_requested dev1,exception_approved an1,exception_requested dev1,exception_approved an1,exception_revoked an1,exception_requested an1"

say "8. an1 revokes dev1's expired exception, which deletes its rule"
as an1 POST "/exceptions/$first/revoke"
check "an1 revokes the expired exception" "$code $(field state)" "200 revoked"
check "no exception's rule is left, so a reset can delete every rule" \
	"$(api GET /rules | jq '[.rules[] | select(.origin | startswith("exception:"))] | length')" 0

say "Result: $fails failed checks"
[ "$fails" = 0 ]
