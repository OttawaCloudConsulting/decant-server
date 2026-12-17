#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# shellcheck disable=SC2154 # lib.sh, which shellcheck reads only with -x, sets status and fails.
# dashboards.sh runs P54's live scenario, decision 10 of the sixth slice, and prints a transcript.
# dev1 is a local Developer, an1 a local Security analyst and vic a local Viewer. Each signs in
# with a password into a cookie jar. dev1 makes a pull token for npm-public, which admits no
# anonymous consumer, and npm 11.7.0 sends it, each install from an empty cache.
#
#	scripts/slice-e2e/dashboards.sh
#
# dev1's installs pass (ms 2.1.3, no advisory), warn (ms 1.0.0, a medium advisory only) and block
# (lodash 4.17.20, high, and the crafted left-pad 1.3.0, malware). npm install of a blocked
# version fails on the packument, which withholds the version, so it records metadata_filtered and
# no block. npm ci of a lockfile that pins the version asks for the tarball, as a CI install does,
# and records the block. An Admin then makes npm-public report-only, and lodash 4.17.20 installs
# as a would-block. A fail-open window follows, with npm's max_data_age at 1ns as the prototype
# made stale data: ms 2.1.3 and ms 1.0.0 install on stale data, and npm ci of lodash 4.17.20
# still fails, because a known reason to block beats incomplete data. With the failure mode at
# fail_closed, npm ci of ms 2.1.3 then fails as
# unverified_stale. The settings go back to their defaults, and dev1 asks for five exceptions,
# at least a second apart from their decisions: an1 approves one with a 1-minute lifetime, which
# expires, approves one, denies one, approves and revokes one, and leaves one waiting.
#
# vic then reads the four dashboards, and a person with no role gets 403. Every number matches a
# recount that sqlite3 runs on the database, written from decision 7's definitions over
# audit_event and policy_exception, never over a rollup, in the window that each dashboard
# answers. The advisory impact's versions are sqlite3's distinct served versions, and each one's
# top severity comes from an1's explain for dev1, because matching an advisory's ranges is Go
# code that sqlite3 cannot recount. A turnaround's Go duration is turned into nanoseconds to match
# the recount's, and the longest wait must fall between the recount's bounds before and after the
# read. No dashboard may name dev1, an1 or vic.
#
# It starts its own processes and stops them on exit: osv-mirror serving data/osv-mirror, one
# fakeupstream for registry.npmjs.org, and decant serve. decant's first OSV poll reads the mirror,
# which also holds the crafted MAL-DECANT-TEST-0001 for left-pad 1.3.0. The mirror needs
# go run ./scripts/osv-mirror build for npm, and serve.sh needs E2E_OSV_DB (default
# data/osv/live.db; an empty file makes the first sync load the whole mirror). E2E_UP and
# E2E_MIRROR move the fakeupstream and the mirror. Secrets never print.
E2E_DIR=${E2E_DIR:-data/slice-e2e-dashboards}
E2E_GW=${E2E_GW:-127.0.0.1:19150}
E2E_API=${E2E_API:-127.0.0.1:19151}
E2E_DEBUG=${E2E_DEBUG:-127.0.0.1:19152}
export E2E_DIR E2E_GW E2E_API E2E_DEBUG
# shellcheck source=scripts/slice-e2e/lib.sh disable=SC1091
source "$(dirname "$0")/lib.sh"
# shellcheck source=scripts/slice-e2e/role-matrix.sh disable=SC1091
source scripts/slice-e2e/role-matrix.sh
# shellcheck source=scripts/slice-e2e/phase3-lib.sh disable=SC1091
source scripts/slice-e2e/phase3-lib.sh
E2E_OSV_DB=${E2E_OSV_DB:-data/osv/live.db}
export E2E_OSV_DB
UP=${E2E_UP:-127.0.0.1:19153}
MIRROR=${E2E_MIRROR:-127.0.0.1:19154}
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
scripts/slice-e2e/serve.sh -fresh -upstream "http://$UP" -osv "http://$MIRROR"
npm_setup

# install SPEC installs SPEC with dev1's token into a new project, from an empty cache, and
# keeps the version of the package that it installed, or none, in installed.
install() {
	local dir=$NPMW/p-$((++installs)) name=${1%@*}
	rm -rf "$NPMW/cache" "$dir"
	mkdir -p "$dir"
	echo '{"name":"p","version":"1.0.0"}' > "$dir/package.json"
	npmin "$dir" dev1 install "$1"
	installed=$(jq -r '.version' "$dir/node_modules/$name/package.json" 2>/dev/null || echo none)
	echo "installed: $installed"
}
installs=0
# lockci NAME VERSION runs npm ci with dev1's token, from an empty cache, on a lockfile that pins
# NAME@VERSION from the registry, so npm asks decant for the tarball and no packument. It keeps
# the version that it installed, or none, in installed, and the request ID that a refusal printed
# in refused.
lockci() {
	local dir=$NPMW/p-$((++installs))
	rm -rf "$NPMW/cache" "$dir"
	mkdir -p "$dir"
	jq -n --arg n "$1" --arg v "$2" '{name: "p", version: "1.0.0", dependencies: {($n): $v}}' > "$dir/package.json"
	jq -n --arg n "$1" --arg v "$2" '{name: "p", version: "1.0.0", lockfileVersion: 3, requires: true,
		packages: {"": {name: "p", version: "1.0.0", dependencies: {($n): $v}},
			("node_modules/" + $n): {version: $v, resolved: "https://registry.npmjs.org/\($n)/-/\($n)-\($v).tgz"}}}' > "$dir/package-lock.json"
	npmin "$dir" dev1 ci
	installed=$(jq -r '.version' "$dir/node_modules/$1/package.json" 2>/dev/null || echo none)
	refused=$(grep -oE 'request ID [0-9a-f]{32}' "$OUT/npm.err" | head -1 | cut -d' ' -f3 || true)
	echo "installed: $installed"
}
refusals=()
# settings applies the jq filter $1 to the settings, as e2e-admin, and prints what changed.
settings() {
	echo "\$ settings: $1"
	api GET /settings | jq -c "$1" | api PUT /settings -d @- > /dev/null
}
verdict() {
	curl -s -b "$(matrix_jar an1)" "$API/explain?account=dev1&package=$1&version=$2&repository=$REPO" |
		jq -r '.decisions[0] | "\(.effect) \(.reason)"'
}

say "Setup: npm $(npm --version), fakeupstream on $UP, OSV from the mirror on $MIRROR"
check "npm-public admits no anonymous consumer" "$(api GET "/repositories/$REPO/anonymous" | jq -r .enabled)" false
for p in dev1=developer an1=security_analyst vic=viewer nobody=; do
	matrix_person "${p%=*}" "${p#*=}"
	check "${p%=*} signs in, a local ${p#*=}" "$(matrix_sign_in "${p%=*}")" 200
done
(umask 077 && curl -sSf -b "$(matrix_jar dev1)" -X POST "$API/me/tokens" -d "{\"purpose\":\"pull\",\"repositories\":[\"$REPO\"]}" |
	jq -r .secret > "$E2E_DIR/token-dev1")
(umask 077 && printf 'registry=%s/%s/\n//%s/%s/:_authToken=%s\nupdate-notifier=false\ncache=%s/cache\n' \
	"$GW" "$REPO" "$E2E_GW" "$REPO" "$(token dev1)" "$NPMW" > "$NPMW/npmrc-dev1")
check "ms 2.1.3 passes" "$(verdict ms 2.1.3)" "allow no_findings"
check "ms 1.0.0 warns" "$(verdict ms 1.0.0)" "warn severity_medium"
check "lodash 4.17.20 blocks" "$(verdict lodash 4.17.20)" "block severity_high"
check "left-pad 1.3.0 blocks as malware" "$(verdict left-pad 1.3.0)" "block malware"

say "1. Installs that pass, warn and block"
install ms@2.1.3
check "ms 2.1.3 installs" "$status $installed" "0 2.1.3"
install ms@1.0.0
check "ms 1.0.0 installs with its warning" "$status $installed" "0 1.0.0"
install lodash@4.17.20
check "npm install lodash@4.17.20 fails" "$([ "$status" != 0 ] && echo yes) $installed" "yes none"
check "on the packument, with no artifact event" \
	"$(db "select sum(kind = 'metadata_filtered') > 0, sum(kind like 'artifact_%') from audit_event where package = 'lodash'" | tr '|' ' ')" "1 0"
lockci lodash 4.17.20
check "npm ci of lodash 4.17.20 fails with a request ID" "$([ "$status" != 0 ] && echo yes) $installed ${refused:+id}" "yes none id"
refusals+=("$refused")
lockci left-pad 1.3.0
check "npm ci of left-pad 1.3.0 fails with a request ID" "$([ "$status" != 0 ] && echo yes) $installed ${refused:+id}" "yes none id"
refusals+=("$refused")

say "2. A report-only repository"
settings ".report_only = {\"$REPO\": true}"
check "lodash 4.17.20 is a report-only would-block" "$(verdict lodash 4.17.20)" "block severity_high"
install lodash@4.17.20
check "lodash 4.17.20 installs as a would-block" "$status $installed" "0 4.17.20"
settings '.report_only = {}'

say "3. A fail-open window: npm's max_data_age at 1ns"
settings '.max_data_age.npm = "1ns"'
check "ms 2.1.3 passes through stale data" "$(verdict ms 2.1.3)" "allow pass_through_stale"
check "ms 1.0.0 warns through stale data" "$(verdict ms 1.0.0)" "warn pass_through_stale"
install ms@2.1.3
check "ms 2.1.3 installs" "$status $installed" "0 2.1.3"
install ms@1.0.0
check "ms 1.0.0 installs on stale data" "$status $installed" "0 1.0.0"
lockci lodash 4.17.20
check "npm ci of lodash 4.17.20 still fails, because a known block beats incomplete data" "$([ "$status" != 0 ] && echo yes) $installed" "yes none"
refusals+=("$refused")

say "4. Fail-closed on the same stale data"
settings '.failure_mode = {"": "fail_closed"}'
check "ms 2.1.3 fails closed" "$(verdict ms 2.1.3)" "block unverified_stale"
lockci ms 2.1.3
check "npm ci of ms 2.1.3 fails" "$([ "$status" != 0 ] && echo yes) $installed" "yes none"
refusals+=("$refused")
settings '.failure_mode = {"": "fail_open"} | del(.max_data_age.npm)'
check "the defaults are back: ms 2.1.3 passes" "$(verdict ms 2.1.3)" "allow no_findings"

say "5. Five exceptions, each decided a second or more after its request"
LODASH='{"repository":"npm-public","package":"lodash","versions":["4.17.20"],"reason":"dashboards","expires_in":"1h"}'
# ask makes a request of dev1's for lodash 4.17.20 with lifetime $1, and keeps its ID in id.
ask() {
	as dev1 POST /exceptions "${LODASH/\"1h\"/\"$1\"}"
	id=$(field id)
	check "dev1 asks for an exception for $1" "$code $(field state)" "201 requested"
}
# decide VERB ID [BODY] makes an1's decision on ID after a second.
decide() {
	sleep 1
	as an1 POST "/exceptions/$2/$1" "${3:-}"
}
ask 1m
decide approve "$id"
expires=$(field expires_at)
ask 1h
decide approve "$id"
ask 1h
decide deny "$id" '{"reason":"use 4.17.21"}'
ask 1h
decide approve "$id"
as an1 POST "/exceptions/$id/revoke"
ask 1h
expire_wait "$expires"
as an1 GET /exceptions
check "the five exceptions' states" "$(jq -r '[.exceptions[].state] | sort | join(",")' "$OUT/body")" "approved,denied,expired,requested,revoked"

say "6. vic, a Viewer, reads the four dashboards, and a person with no role gets 403"
for d in blocks fail-open impact exceptions; do
	as nobody GET "/dashboards/$d"
	check "nobody reads $d: 403" "$code" 403
done
read_dashboards vic 'dev1|an1|vic'

say "7. Blocks against a recount of enforced blocks and report-only would-blocks"
recount_blocks
check "the blocks hold malware, severity_high, unverified_stale and a would-block" \
	"$(jq -r '[.days[].by[] | select(.enforced > 0) | .reason] | unique | join(",")' "$OUT/blocks") $(jq .report_only "$OUT/blocks")" \
	"malware,severity_high,unverified_stale 1"
check "the latest blocks hold each request ID that npm printed for a refusal" \
	"$(jq -r '[.latest[].request_id] | sort | join(" ")' "$OUT/blocks")" "$(printf '%s\n' "${refusals[@]}" | sort | paste -sd' ' -)"

say "8. Fail-open against a recount of unverified decisions that did not block"
recount_fail_open
check "the recount has the two stale installs" "$(db "select count(*) from audit_event where kind = 'artifact_served' and basis = 4 and effect <> 3 and at >= $lo")" 2

say "9. The advisory impact against sqlite3's served versions and an1's explain of each"
recount_impact an1 dev1
check "the impact holds lodash 4.17.20 high, ms 1.0.0 medium and ms 2.1.3 none" "$(jq -c .severities "$OUT/impact")" \
	'{"critical":0,"high":1,"low":0,"medium":1,"none":1,"unrated":0}'

say "10. Exception turnaround against a recount of policy_exception"
recount_exceptions
revoke_approved an1

say "Result: $fails failed checks"
[ "$fails" = 0 ]
