#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# anonymous-ci.sh measures a cold npm ci through decant as the anonymous consumer: P36's perf
# box. Each round runs npm ci on lockfiles/ci-load twice, alternating which goes first:
#
#   token      with token A, the baseline
#   anonymous  with no token
#
# Each run starts decant serve on a fresh copy of data/osv/live.db, so the gateway cache is
# empty, and npm from an empty cache. Both sides run with the same settings: npm-public admits
# anonymous consumers from ::1/128 and 127.0.0.0/8, so only the credential differs, and runs
# report-only, because the synced advisories block some lockfile versions, such as
# websocket-driver 0.7.5. decant reads registry.npmjs.org itself, and its OSV source is
# data/osv-mirror, which adds one record to the copy, so no bulk load runs.
#
#	scripts/slice-e2e/anonymous-ci.sh [rounds]     (default 5)
#
# After each run the script checks that no response was a 429, that every tarball request has an
# audit_event row, and that every artifact event names the side's consumer, and after each round
# that both sides added the same packages. The commit wait is the change in audit.commit_wait across the run. Rows go to
# $E2E_DIR/rounds.tsv and the summary to stdout.
E2E_DIR=${E2E_DIR:-data/slice-e2e-anon}
E2E_GW=${E2E_GW:-127.0.0.1:18880}
E2E_API=${E2E_API:-127.0.0.1:18881}
E2E_DEBUG=${E2E_DEBUG:-127.0.0.1:18882}
E2E_MIRROR=${E2E_MIRROR:-127.0.0.1:18884}
export E2E_DIR E2E_GW E2E_API E2E_DEBUG
# shellcheck source=scripts/slice-e2e/lib.sh
source "$(dirname "$0")/lib.sh"
ROUNDS=${1:-5}
LOCK=scripts/slice-e2e/lockfiles/ci-load
[ -f data/osv-mirror/npm/all.zip ] || { echo "missing data/osv-mirror: go run ./scripts/osv-mirror build" >&2; exit 1; }

mirror_pid=""
cleanup() {
	scripts/slice-e2e/serve.sh -stop
	[ -z "$mirror_pid" ] || kill "$mirror_pid" 2>/dev/null || true
}
trap cleanup EXIT
trap 'exit 130' INT TERM

go build -o bin/osv-mirror ./scripts/osv-mirror
bin/osv-mirror serve -dir data/osv-mirror -addr "$E2E_MIRROR" > "$E2E_DIR/osv-mirror.log" 2>&1 &
mirror_pid=$!
W=$(cd "$E2E_DIR" && pwd)/npm

# run SIDE runs npm ci as token A (SIDE token) or with no token (SIDE anonymous) through a fresh
# decant, and sets took and the summary fields that the round prints.
run() {
	local side=$1 logstart=1 before after start status=0
	scripts/slice-e2e/serve.sh -stop
	rm -rf "$W"
	mkdir -p "$W/project"
	cp "$LOCK/package.json" "$LOCK/package-lock.json" "$W/project/"
	[ ! -f "$E2E_DIR/serve.log" ] || logstart=$(($(wc -l < "$E2E_DIR/serve.log") + 1))
	scripts/slice-e2e/serve.sh -fresh -osv "http://$E2E_MIRROR" > /dev/null
	api PUT /settings -d "$(api GET /settings | jq -c --arg r "$REPO" '.report_only = {($r): true}')" > /dev/null
	api PUT "/repositories/$REPO/anonymous" -d '{"enabled":true,"ranges":["::1/128","127.0.0.0/8"]}' > /dev/null
	{
		printf 'registry=%s/%s/\nupdate-notifier=false\ncache=%s/cache\n' "$GW" "$REPO" "$W"
		[ "$side" = anonymous ] || printf '//%s/%s/:_authToken=%s\n' "$E2E_GW" "$REPO" "$(token ci-a)"
	} > "$W/npmrc"
	chmod 600 "$W/npmrc"
	before=$(vars | jq -c .audit.commit_wait.buckets)
	start=$(now)
	(cd "$W/project" && NPM_CONFIG_USERCONFIG="$W/npmrc" NPM_CONFIG_GLOBALCONFIG=/dev/null \
		npm ci --prefer-online --ignore-scripts --no-audit --no-fund) > "$E2E_DIR/npm-$side.out" 2>&1 || status=$?
	took=$(echo "$(now) - $start" | bc)
	after=$(vars | jq -c .audit.commit_wait.buckets)
	[ "$status" = 0 ] || { echo "npm ci ($side) exited $status:" >&2; tail -20 "$E2E_DIR/npm-$side.out" >&2; exit 1; }
	added=$(grep -oE 'added [0-9]+ packages' "$E2E_DIR/npm-$side.out" | grep -oE '[0-9]+' || echo 0)
	wait_ms=$(pct "$before" "$after")

	tail -n "+$logstart" "$E2E_DIR/serve.log" | grep 'gateway request' > "$E2E_DIR/access.log" || true
	grep -E 'path=[^ ]*\.tgz ' "$E2E_DIR/access.log" > "$E2E_DIR/tgz.log" || true
	grep -oE 'request_id=[0-9a-f]+' "$E2E_DIR/tgz.log" | cut -d= -f2 | sort > "$E2E_DIR/artifact-ids"
	db "select request_id from audit_event where kind like 'artifact%'" | sort > "$E2E_DIR/audited-ids"
	unaudited=$(comm -23 "$E2E_DIR/artifact-ids" "$E2E_DIR/audited-ids" | wc -l | tr -d ' ')
	requests=$(wc -l < "$E2E_DIR/access.log" | tr -d ' ')
	limited=$(grep -c 'status=429' "$E2E_DIR/access.log" || true)
	statuses=$(grep -oE 'status=[0-9]+' "$E2E_DIR/access.log" | sort | uniq -c | awk '{printf "%s%s:%s", sep, $2, $1; sep=","}' | sed 's/status=//g')
	tgz_ms=$(grep -oE 'ms=[0-9.]+' "$E2E_DIR/tgz.log" | cut -d= -f2 | sort -n | awk '{a[NR] = $1} END {printf "%s/%s", a[int((NR + 1) / 2)], a[int(NR * 0.95 + 0.5)]}')
	consumers=$(db "select consumer_id || ' ' || consumer_kind || ' ' || iif(credential_id = '', 'no-credential', 'credential') || ' x' || count(*)
		from audit_event where kind like 'artifact%' group by consumer_id, consumer_kind, credential_id = ''" | paste -sd, -)
	want_consumer="ci-a 1 credential"
	[ "$side" = token ] || want_consumer="anonymous 3 no-credential"
	[ "$added" -gt 0 ] && [ "$limited" = 0 ] && [ "$unaudited" = 0 ] && [ "${consumers% x*}" = "$want_consumer" ] ||
		{ echo "$side run failed a check: added $added, $limited 429s, $unaudited unaudited, consumers $consumers" >&2; exit 1; }
}

say "Setup: npm $(npm --version), $(jq '.packages | length - 1' "$LOCK/package-lock.json") lockfile packages, $ROUNDS rounds, uptime: $(uptime)"
printf 'round\tside\tload\tseconds\trequests\tstatuses\ttgz_ms_p50/p95\tcommit_wait_n/p50/p95/p99\tconsumers\n' > "$E2E_DIR/rounds.tsv"
for round in $(seq 1 "$ROUNDS"); do
	order="token anonymous"
	[ $((round % 2)) = 0 ] && order="anonymous token"
	for side in $order; do
		load=$(uptime | sed 's/.*load averages*: //')
		run "$side"
		if [ "$side" = token ]; then token_took=$took token_added=$added; else anonymous_took=$took anonymous_added=$added; fi
		printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$round" "$side" "$load" "$took" "$requests" "$statuses" "$tgz_ms" "$(echo "$wait_ms" | tr '\t' '/')" "$consumers" >> "$E2E_DIR/rounds.tsv"
		echo "round $round $side: ${took}s, $requests requests ($statuses), tarball ms p50/p95 $tgz_ms, commit wait n/p50/p95/p99 ms $(echo "$wait_ms" | tr '\t' '/'), $consumers, load $load"
	done
	ratio=$(echo "scale=3; $anonymous_took / $token_took" | bc)
	[ "$anonymous_added" = "$token_added" ] || { echo "round $round: token added $token_added packages, anonymous $anonymous_added" >&2; exit 1; }
	echo "round $round: token ${token_took}s, anonymous ${anonymous_took}s, ratio $ratio, $token_added packages added by each"
	printf 'summary\t%s\t%s\t%s\t%s\n' "$round" "$token_took" "$anonymous_took" "$ratio" >> "$E2E_DIR/rounds.tsv"
done
say "Ratios, anonymous over token: $(grep '^summary' "$E2E_DIR/rounds.tsv" | cut -f5 | sort -n | paste -sd' ' -)"
