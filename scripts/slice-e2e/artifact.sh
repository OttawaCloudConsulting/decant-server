#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# artifact.sh runs the P11 live scenarios A to E with npm and prints a transcript. It starts its
# own processes and stops them on exit: fakeupstream proxying registry.npmjs.org, osv-mirror
# serving data/osv-mirror, and decant serve (serve.sh -fresh) in front of both. decant's first
# OSV poll reads the mirror and so takes in MAL-DECANT-TEST-0001, which covers every left-pad
# version. Each scenario starts from reset.sh -cache: no rules, default settings, and empty npm
# and gateway caches.
#
#	scripts/slice-e2e/artifact.sh
#
# The mirror comes from go run ./scripts/osv-mirror build, which downloads the OSV export.
# E2E_UP and E2E_MIRROR move fakeupstream and the mirror.
# shellcheck source=scripts/slice-e2e/lib.sh
source "$(dirname "$0")/lib.sh"
UP=${E2E_UP:-127.0.0.1:18183}
MIRROR=${E2E_MIRROR:-127.0.0.1:18184}
LOCKS=scripts/slice-e2e/lockfiles
[ -f data/osv-mirror/npm/all.zip ] || { echo "missing data/osv-mirror: go run ./scripts/osv-mirror build" >&2; exit 1; }

pids=()
upstream_pid=""
cleanup() {
	scripts/slice-e2e/serve.sh -stop
	for p in $upstream_pid ${pids[@]+"${pids[@]}"}; do kill "$p" 2>/dev/null || true; done
	rm -rf "$OUT"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

go build -o bin/fakeupstream ./cmd/fakeupstream
go build -o bin/osv-mirror ./scripts/osv-mirror
bin/osv-mirror serve -dir data/osv-mirror -addr "$MIRROR" > "$E2E_DIR/osv-mirror.log" 2>&1 &
pids+=($!)
# upstream (re)starts fakeupstream with the given flags, logging to $E2E_DIR/upstream.log.
upstream() {
	[ -z "$upstream_pid" ] || { kill "$upstream_pid"; wait "$upstream_pid" 2>/dev/null || true; }
	bin/fakeupstream -proxy https://registry.npmjs.org -addr "$UP" -log "$E2E_DIR/upstream.log" "$@" 2> "$E2E_DIR/fakeupstream.err" &
	upstream_pid=$!
	for _ in $(seq 1 50); do grep -q listening "$E2E_DIR/fakeupstream.err" && return; sleep 0.1; done
	echo "fakeupstream did not start" >&2
	exit 1
}
upstream
scripts/slice-e2e/serve.sh -stop
scripts/slice-e2e/serve.sh -fresh -upstream "http://$UP" -osv "http://$MIRROR"
npm_setup

# begin marks the start of a scenario in the audit table and the fakeupstream log.
begin() {
	say "$1"
	scripts/slice-e2e/reset.sh -cache
	mark=$(db "select coalesce(max(rowid), 0) from audit_event")
	logged=$(wc -l < "$E2E_DIR/upstream.log")
}
# events prints the artifact events since the scenario began.
events() {
	echo "\$ sqlite3 decant.db \"select request_id, kind, consumer_id, package, version, effect, reason, finding_ids from audit_event where kind like 'artifact%' and rowid > \$mark\""
	db "select request_id, kind, consumer_id, package, version, effect, reason, coalesce(finding_ids, '') from audit_event where kind like 'artifact%' and rowid > $mark"
}
count_events() { db "select count(*) from audit_event where rowid > $mark and kind = '$1'"; }
# fetched counts the upstream requests since the scenario began whose path ends with $1.
fetched() { tail -n +$((logged + 1)) "$E2E_DIR/upstream.log" | jq -r .path | grep -c -- "$1\$" || true; }
request_id() { grep -oE 'request ID [0-9a-f]{32}' "$OUT/npm.err" | head -1 | cut -d' ' -f3; }
# get ACCOUNT PATH fetches a gateway path with curl, prints the status, the request ID and a
# short body, and keeps the body in $OUT/body.
get() {
	echo "\$ curl -H 'Authorization: Bearer <token of $1>' $GW/$REPO/$2"
	code=$(curl -s -o "$OUT/body" -D "$OUT/headers" -w '%{http_code}' -H "Authorization: Bearer $(token "$1")" "$GW/$REPO/$2")
	rid=$(grep -i '^x-request-id:' "$OUT/headers" | tr -d '\r' | cut -d' ' -f2)
	size=$(wc -c < "$OUT/body" | tr -d ' ')
	echo "HTTP $code, X-Request-Id $rid, $size body bytes"
	if [ "$size" -lt 1024 ] && ! gzipped; then cat "$OUT/body"; fi
}
gzipped() { [ "$(head -c 2 "$OUT/body" | xxd -p)" = 1f8b ] || LC_ALL=C grep -q $'\x1f\x8b' "$OUT/body"; }
blobs() { find "$E2E_DIR/blobs/sha256" -type f | sort; }
project() {
	rm -rf "${NPMW:?}/${1:?}"
	mkdir -p "$NPMW/$1"
	[ -z "${2:-}" ] || cp "$LOCKS/$2/package.json" "$LOCKS/$2/package-lock.json" "$NPMW/$1/"
	echo "$NPMW/$1"
}

say "Setup: npm $(npm --version), fakeupstream on $UP proxying registry.npmjs.org, OSV from the mirror on $MIRROR"
echo "$(db "select count(*) from osv_advisory") OSV advisories; MAL-DECANT-TEST-0001: $(db "select count(*) from osv_affected where advisory_id = 'MAL-DECANT-TEST-0001' and package = 'left-pad'") row for left-pad"

begin "A. Never-seen version"
dir=$(project a left-pad)
echo "lockfile pins: $(jq -c '.packages["node_modules/left-pad"] | {version, resolved}' "$dir/package-lock.json")"
npmin "$dir" ci-a ci
id=$(request_id)
check "npm ci exits non-zero" "$([ "$status" != 0 ] && echo yes)" yes
check "npm prints the gateway's error with a request ID" "$(grep -cE "decant refused left-pad@1.3.0 \(malware\), request ID [0-9a-f]{32}$" "$OUT/npm.err")" 1
check "upstream never sent left-pad-1.3.0.tgz" "$(fetched /left-pad-1.3.0.tgz)" 0
check "one artifact_refused row" "$(count_events artifact_refused)" 1
check "the row carries npm's request ID and the finding" "$(db "select reason || ' ' || finding_ids from audit_event where request_id = '$id' and kind = 'artifact_refused'")" 'malware ["MAL-DECANT-TEST-0001"]'
events
echo "Every version hidden: npm install in an empty project"
dir=$(project a-install)
npmin "$dir" ci-a install left-pad
check "npm install left-pad exits non-zero" "$([ "$status" != 0 ] && echo yes)" yes
check "no tarball request reached upstream" "$(fetched .tgz)" 0

begin "B. Corrupt tarball"
upstream -corrupt is-number-7.0.0.tgz
echo "fakeupstream restarted with -corrupt is-number-7.0.0.tgz"
get ci-a is-number > /dev/null
echo "packument cached: HTTP $code"
before_blobs=$(blobs)
before_mismatch=$(vars | jq .gateway.integrity_mismatches)
get ci-a is-number/-/is-number-7.0.0.tgz
check "status" "$code" 502
check "body under 1 KB" "$((size < 1024))" 1
check "no gzip magic bytes" "$(gzipped && echo found || echo none)" none
check "body quotes the request ID" "$(grep -c "$rid" "$OUT/body")" 1
check "upstream served the corrupted file" "$(tail -n +$((logged + 1)) "$E2E_DIR/upstream.log" | jq -r 'select(.corrupted) | .path')" /is-number/-/is-number-7.0.0.tgz
check "blob directory unchanged" "$(blobs)" "$before_blobs"
check "no cache_artifact row" "$(db "select count(*) from cache_artifact")" 0
check "audit_event records integrity_mismatch" "$(db "select kind || ' ' || reason from audit_event where request_id = '$rid'")" "artifact_refused integrity_mismatch"
check "gateway.integrity_mismatches rose by one" "$(($(vars | jq .gateway.integrity_mismatches) - before_mismatch))" 1
events
upstream
echo "fakeupstream restarted without -corrupt"

begin "C. Audit failure"
echo "failure_mode: $(api GET /settings | jq -c .failure_mode)"
trigger="CREATE TRIGGER audit_fail BEFORE INSERT ON audit_event BEGIN SELECT RAISE(ABORT, 'injected'); END;"
echo "\$ sqlite3 decant.db \"$trigger\""
db "$trigger"
get ci-a is-number/-/is-number-6.0.0.tgz
check "status" "$code" 503
check "body quotes the request ID" "$(grep -c "$rid" "$OUT/body")" 1
check "no gzip magic bytes" "$(gzipped && echo found || echo none)" none
check "no audit row for the request" "$(db "select count(*) from audit_event where request_id = '$rid'")" 0
echo "\$ sqlite3 decant.db \"DROP TRIGGER audit_fail;\""
db "DROP TRIGGER audit_fail;"
get ci-a is-number/-/is-number-6.0.0.tgz
check "status after DROP TRIGGER" "$code" 200
check "the body is the tarball" "$(gzipped && echo found || echo none)" found
check "integrity matches the registry's" "sha512-$(openssl dgst -sha512 -binary "$OUT/body" | base64 | tr -d '\n')" \
	"$(curl -s https://registry.npmjs.org/is-number/6.0.0 | jq -r .dist.integrity)"
events

begin "D. Two consumers"
stats() { curl -sSf "http://$E2E_DEBUG/debug/cache"; }
before=$(stats)
rule '{"target":{"ecosystem":"npm","name":{"kind":"exact","value":"is-number"},"versions":{"exact":["7.0.0"]}},"scope":{"kind":"everyone"},"action":"block","reason":"scenario D"}'
rule '{"target":{"ecosystem":"npm","name":{"kind":"exact","value":"is-number"},"versions":{"exact":["7.0.0"]}},"scope":{"kind":"consumer","id":"ci-b"},"action":"allow","reason":"scenario D: ci-b may use 7.0.0"}'
dir=$(project d-b is-number)
npmin "$dir" ci-b ci
check "npm ci with token B succeeds" "$status" 0
check "token B installed is-number 7.0.0" "$(jq -r .version "$dir/node_modules/is-number/package.json")" 7.0.0
rm -rf "$NPMW/cache"
npmin "$dir" ci-b ci
check "warm npm ci with token B succeeds" "$status" 0
rm -rf "$NPMW/cache"
echo "npm cache emptied, so token A's run asks the gateway"
dir=$(project d-a is-number)
npmin "$dir" ci-a ci
check "npm ci with token A fails" "$([ "$status" != 0 ] && echo yes)" yes
check "npm prints a 403 with the gateway's error" "$(grep -cE "npm error 403 403 Forbidden.*decant refused is-number@7.0.0 \(rule_block\), request ID [0-9a-f]{32}$" "$OUT/npm.err")" 1
id=$(request_id)
check "the request ID names token A's refusal" "$(db "select kind || ' ' || consumer_id from audit_event where request_id = '$id'")" "artifact_refused ci-a"
check "upstream sent is-number-7.0.0.tgz once" "$(fetched /is-number-7.0.0.tgz)" 1
after=$(stats)
check "one hit and one miss across three installs" \
	"$(jq -r --argjson b "$before" '[.hits - $b.hits, .misses - $b.misses] | @tsv' <<<"$after")" $'1\t1'
check "referenced bytes match the distinct catalog digests" "$(jq .referenced_bytes <<<"$after")" \
	"$(db 'SELECT sum(n) FROM (SELECT max(size) n FROM (SELECT blob,size FROM cache_metadata UNION ALL SELECT blob,size FROM cache_artifact) GROUP BY blob)')"
events

begin "E. Install after re-pointing"
rule '{"target":{"ecosystem":"npm","name":{"kind":"exact","value":"is-number"},"versions":{"exact":["7.0.0"]}},"scope":{"kind":"everyone"},"action":"block","reason":"scenario E"}'
dir=$(project e)
npmin "$dir" ci-a install is-number
check "npm install exits 0" "$status" 0
check "installed version" "$(jq -r .version "$dir/node_modules/is-number/package.json")" 6.0.0
check "saved range" "$(jq -r '.dependencies["is-number"]' "$dir/package.json")" ^6.0.0
check "upstream sent is-number-6.0.0.tgz" "$(fetched /is-number-6.0.0.tgz)" 1
events

scripts/slice-e2e/reset.sh -cache
say "Result: $fails failed checks"
[ "$fails" = 0 ]
