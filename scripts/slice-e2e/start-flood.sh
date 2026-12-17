#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# start-flood.sh runs P48's live and perf boxes (issue #56) against trunk and the branch. It makes
# two sibling copies back to back with git archive, trunk from E2E_BASE (default origin/main) and
# the branch from HEAD, and starts each side's decant with that copy's own serve.sh, so each side
# runs its own build. Dex v2.46.1 runs as the provider dex1 (dex.sh), with the person alice.
#
#	scripts/slice-e2e/start-flood.sh [rounds]     (default 5; 0 runs only the upgrade)
#
# The rounds, the perf box. Each round runs four sides in an order that rotates each round: each
# build once quiet and once flooded. A flooded side keeps 64 GET /api/v1/auth/dex1/start requests
# in flight (startflood/) from 10.0.0.1, which the trusted peer 127.0.0.1 names in
# X-Forwarded-For, for the whole install. Each side starts its build's decant serve with
# 127.0.0.1/32 trusted on a fresh copy of data/osv/live.db, so the gateway cache and the audit
# table hold nothing from an earlier side, and npm ci of lockfiles/ci-load from an empty cache with
# ci-a's token. npm-public runs report-only, because synced advisories block some lockfile
# versions. decant reads registry.npmjs.org itself, and its OSV source is data/osv-mirror.
#
# After each side the script checks that npm exited 0, that no gateway response was a 429, and
# that every tarball request has an audit event. After a flooded side it checks that the flood
# began before npm ci and ended after it, had no transport error and got only 302s,
# and that alice then signs in through Dex from a fresh address and from 10.0.0.1, each ending in
# me naming dex1:alice. The commit wait is the change in audit.commit_wait across the npm ci,
# against section 8's budget of 100 ms at p95 and 250 ms at p99. decant's CPU is ps's cputime
# across the npm ci.
#
# The script exits nonzero when a check fails, or when the branch's flooded sides fail the box:
# the median of their commit wait's p95 is over 100 ms or of its p99 over 250 ms, or the median of
# their installs over their round's quiet install of the same build is above 1.5. Trunk's flooded
# sides are judged the same way without failing the
# script. Rows go to $E2E_DIR/rounds.tsv and the summary to stdout.
E2E_DIR=${E2E_DIR:-data/slice-e2e-start-flood}
E2E_GW=${E2E_GW:-127.0.0.1:18680}
E2E_API=${E2E_API:-127.0.0.1:18681}
E2E_DEBUG=${E2E_DEBUG:-127.0.0.1:18682}
E2E_MIRROR=${E2E_MIRROR:-127.0.0.1:18684}
E2E_DEX=${E2E_DEX:-18685}
E2E_BASE=${E2E_BASE:-origin/main}
export E2E_DIR E2E_GW E2E_API E2E_DEBUG
# shellcheck source=scripts/slice-e2e/dex.sh disable=SC1091
source "$(dirname "$0")/dex.sh"
# Each copy's serve.sh runs from its own directory, so the paths it shares with this script are
# absolute.
E2E_DIR=$(cd "$E2E_DIR" && pwd)
E2E_OSV_DB=${E2E_OSV_DB:-$PWD/data/osv/live.db}
export E2E_DIR E2E_OSV_DB
ROUNDS=${1:-5}
LOCK=scripts/slice-e2e/lockfiles/ci-load
SRC=10.0.0.1
INFLIGHT=64
[ -f data/osv-mirror/npm/all.zip ] || { echo "missing data/osv-mirror: go run ./scripts/osv-mirror build" >&2; exit 1; }
[ -f "$E2E_OSV_DB" ] || { echo "missing $E2E_OSV_DB: see TestLiveSync in internal/findings/osv" >&2; exit 1; }

mirror_pid="" flood_pid=""
flood_stop() {
	[ -n "$flood_pid" ] || return 0
	kill -TERM "$flood_pid" 2>/dev/null || true
	wait "$flood_pid" 2>/dev/null || true
	flood_pid=""
	flood_ended=$(now)
}
cleanup() {
	flood_stop
	scripts/slice-e2e/serve.sh -stop
	[ -z "$mirror_pid" ] || kill "$mirror_pid" 2>/dev/null || true
	dex_stop_all
}
trap cleanup EXIT
trap 'exit 130' INT TERM

fails=0
rm -rf "$E2E_DIR/trunk" "$E2E_DIR/branch"
mkdir -p "$E2E_DIR/trunk" "$E2E_DIR/branch"
git archive "$E2E_BASE" | tar -x -C "$E2E_DIR/trunk"
git archive HEAD | tar -x -C "$E2E_DIR/branch"
for build in trunk branch; do (cd "$E2E_DIR/$build" && go build -o bin/decant ./cmd/decant); done
go build -o bin/osv-mirror ./scripts/osv-mirror
go build -o bin/startflood ./scripts/slice-e2e/startflood
bin/osv-mirror serve -dir data/osv-mirror -addr "$E2E_MIRROR" > "$E2E_DIR/osv-mirror.log" 2>&1 &
mirror_pid=$!
for _ in $(seq 1 50); do grep -q '^serving ' "$E2E_DIR/osv-mirror.log" && break; sleep 0.1; done
dex_start dex1 "$E2E_DEX" "$API/auth/dex1/callback" alice
PROVIDERS="[$(dex_provider dex1 '{"default_role": "developer"}')]"
T=$E2E_DIR/jars
W=$E2E_DIR/npm
mkdir -p "$T"

# serve BUILD FLAGS... restarts decant as BUILD's copy builds it, with serve.sh's FLAGS and dex1,
# and waits until decant has read dex1's discovery document.
serve() {
	local build=$1
	shift
	scripts/slice-e2e/serve.sh -stop
	"$E2E_DIR/$build/scripts/slice-e2e/serve.sh" "$@" -osv "http://$E2E_MIRROR" -providers "$PROVIDERS" > /dev/null
	for _ in $(seq 100); do [ "$(api GET /providers | jq -r '.providers[0].available')" = true ] && return; sleep 0.1; done
	echo "decant did not discover dex1" >&2
	exit 1
}

# to_callback JAR [SRC] signs alice in at Dex in a browser that holds JAR, from SRC when given,
# and prints the callback URL that Dex sends the browser to, without following it.
to_callback() {
	local jar=$1 xff=() form next hops=0
	[ -z "${2:-}" ] || xff=(-H "X-Forwarded-For: $2")
	form=$(curl -sS -c "$jar" -b "$jar" ${xff[@]+"${xff[@]}"} -L -o /dev/null -w '%{url_effective}' "$API/auth/dex1/start")
	next=$(curl -sS -c "$jar" -b "$jar" -o /dev/null -w '%{redirect_url}' --data-urlencode "login=alice@example.com" \
		--data-urlencode "password@$E2E_DIR/dex-dex1/password-alice" "$form")
	# Dex answers the form with a redirect to its approval step, which redirects to the callback.
	while [[ $next != "$API"* ]]; do
		hops=$((hops + 1))
		[ -n "$next" ] && [ "$hops" -le 5 ] || { echo "to_callback: no redirect to $API after $hops hops" >&2; return 1; }
		next=$(curl -sS -c "$jar" -b "$jar" -o /dev/null -w '%{redirect_url}' "$next")
	done
	echo "$next"
}

# callback JAR URL [SRC] follows the callback URL with JAR's cookies, from SRC when given, and
# prints the status.
callback() {
	local xff=()
	[ -z "${3:-}" ] || xff=(-H "X-Forwarded-For: $3")
	curl -sS -c "$1" -b "$1" ${xff[@]+"${xff[@]}"} -o "$T/body" -w '%{http_code}' "$2"
}

# me JAR [SRC] prints the name that GET /api/v1/me gives JAR's session, or its error.
me() {
	local xff=()
	[ -z "${2:-}" ] || xff=(-H "X-Forwarded-For: $2")
	curl -sS -b "$1" ${xff[@]+"${xff[@]}"} "$API/me" | jq -r '.name // .error'
}

# signin SRC signs alice in through Dex from SRC and prints the start's status and what me names.
signin() {
	local jar=$T/signin code
	rm -f "$jar"
	code=$(curl -sS -c "$jar" -b "$jar" -H "X-Forwarded-For: $1" -o /dev/null -w '%{http_code}' "$API/auth/dex1/start")
	[ "$code" = 302 ] || { echo "start $code"; return; }
	rm -f "$jar"
	callback "$jar" "$(to_callback "$jar" "$1")" "$1" > /dev/null
	echo "start 302, me $(me "$jar" "$1")"
}

# reasons prints the reason of each sign_in_failed event after the rowid $1, oldest first.
reasons() { db "select detail ->> 'reason' from audit_event where kind = 'sign_in_failed' and rowid > $1 order by rowid" | paste -sd, -; }
mark() { db "select coalesce(max(rowid), 0) from audit_event"; }

say "Setup: npm $(npm --version), $ROUNDS rounds, trunk $(git rev-parse --short "$E2E_BASE"), branch $(git rev-parse --short HEAD), $INFLIGHT starts in flight from $SRC, $(sysctl -n hw.ncpu) cores, uptime: $(uptime)"

say "Upgrade: trunk writes the database, and the branch finishes an in-flight sign-in"
rm -f "${T:?}"/*
serve trunk -fresh
dex_sign_in dex1 alice "$API/auth/dex1/start" "$T/trunk" > /dev/null
check "trunk signs alice in" "$(me "$T/trunk")" dex1:alice
flight=$(to_callback "$T/flight")
check "trunk supports sealed cookies" "$(db "select version >= 8 from schema_version where owner = 'identity'")" 1
echo "trunk's sign-in cookie holds $(awk '$6 == "__Host-decant_signin" {print length($7)}' "$T/flight") characters"
serve branch
check "the branch's identity schema version" "$(db "select version from schema_version where owner = 'identity'")" 9
check "identity_sign_in_state and its index are gone" "$(db "select count(*) from sqlite_schema where name like 'identity_sign_in_state%'")" 0
check "one sign-in key" "$(db "select count(*) from identity_sign_in_key")" 1
check "the callback of the sign-in in flight across the upgrade" "$(callback "$T/flight" "$flight")" 302
check "the sealed state from before the upgrade" "$(me "$T/flight")" dex1:alice
check "alice's session from before the upgrade" "$(me "$T/trunk")" dex1:alice

cb=$(to_callback "$T/a")
cp "$T/a" "$T/a-before"
echo "the branch's sign-in cookie holds $(awk '$6 == "__Host-decant_signin" {print length($7)}' "$T/a-before") characters"
check "jar a's callback" "$(callback "$T/a" "$cb")" 302
check "jar a's me" "$(me "$T/a")" dex1:alice
check "the sign-in cookie is cleared" "$(awk '$6 == "__Host-decant_signin"' "$T/a" | wc -l | tr -d ' ')" 0
m=$(mark)
check "jar a's finished callback replayed with its earlier cookie" "$(callback "$T/a-before" "$cb")" 302
echo "answer: $(cat "$T/body")"
check "the replay's sign_in_failed reason" "$(reasons "$m")" exchange_failed
echo "the replay's event: $(db "select detail from audit_event where kind = 'sign_in_failed' and rowid > $m")"
cb=$(to_callback "$T/b")
cp "$T/a-before" "$T/c"
m=$(mark)
check "jar b's callback with jar a's cookie" "$(callback "$T/c" "$cb")" 302
check "its sign_in_failed reason" "$(reasons "$m")" unknown_state
check "jar b's callback with its own cookie" "$(callback "$T/b" "$cb")" 302
check "jar b's me" "$(me "$T/b")" dex1:alice
echo "sign-in events: $(db "select kind || ' ' || coalesce(detail ->> 'reason', '') from audit_event where kind like 'sign_in%' order by rowid" | paste -sd, -)"
[ "$fails" = 0 ] || { echo "the upgrade failed $fails checks" >&2; exit 1; }
[ "$ROUNDS" -gt 0 ] || exit 0

# run BUILD SIDE runs npm ci with ci-a's token through BUILD's decant, quiet (SIDE quiet) or beside
# the flood (SIDE flood), and sets took, added, wait_ms, budget, cpu and flood.
run() {
	local build=$1 side=$2 logstart=1 before after start status=0 pid cpu0 cpu1 n302
	rm -rf "$W"
	mkdir -p "$W/project"
	cp "$LOCK/package.json" "$LOCK/package-lock.json" "$W/project/"
	[ ! -f "$E2E_DIR/serve.log" ] || logstart=$(($(wc -l < "$E2E_DIR/serve.log") + 1))
	serve "$build" -fresh -trusted 127.0.0.1/32
	pid=$(cat "$E2E_DIR/decant.pid")
	api PUT /settings -d "$(api GET /settings | jq -c --arg r "$REPO" '.report_only = {($r): true}')" > /dev/null
	(umask 077 && printf 'registry=%s/%s/\nupdate-notifier=false\ncache=%s/cache\n//%s/%s/:_authToken=%s\n' \
		"$GW" "$REPO" "$W" "$E2E_GW" "$REPO" "$(token ci-a)" > "$W/npmrc")
	rm -f "$E2E_DIR/flood.json"
	if [ "$side" = flood ]; then
		bin/startflood -url "$API/auth/dex1/start" -xff "$SRC" -c "$INFLIGHT" -out "$E2E_DIR/flood.json" &
		flood_pid=$!
		flood_began=$(now)
		sleep 0.5
	fi
	before=$(vars | jq -c .audit.commit_wait.buckets)
	cpu0=$(ps -o cputime= -p "$pid")
	start=$(now)
	(cd "$W/project" && NPM_CONFIG_USERCONFIG="$W/npmrc" NPM_CONFIG_GLOBALCONFIG=/dev/null \
		npm ci --prefer-online --ignore-scripts --no-audit --no-fund) > "$E2E_DIR/npm-$build-$side.out" 2>&1 || status=$?
	took=$(echo "$(now) - $start" | bc)
	after=$(vars | jq -c .audit.commit_wait.buckets)
	cpu1=$(ps -o cputime= -p "$pid")
	flood_stop
	[ "$status" = 0 ] || { echo "npm ci ($build $side) exited $status:" >&2; tail -20 "$E2E_DIR/npm-$build-$side.out" >&2; exit 1; }
	added=$(grep -oE 'added [0-9]+ packages' "$E2E_DIR/npm-$build-$side.out" | grep -oE '[0-9]+' || echo 0)
	wait_ms=$(pct "$before" "$after")
	cpu=$(perl -e 'sub secs { my $t = 0; $t = $t * 60 + $_ for split /:/, $_[0]; $t } my $d = secs($ARGV[1]) - secs($ARGV[0]); printf "%.1f s CPU, %.0f%% of a core", $d, 100 * $d / $ARGV[2]' "$cpu0" "$cpu1" "$took")

	tail -n "+$logstart" "$E2E_DIR/serve.log" | grep 'gateway request' > "$E2E_DIR/access.log" || true
	grep -E 'path=[^ ]*\.tgz ' "$E2E_DIR/access.log" > "$E2E_DIR/tgz.log" || true
	grep -oE 'request_id=[0-9a-f]+' "$E2E_DIR/tgz.log" | cut -d= -f2 | sort > "$E2E_DIR/artifact-ids"
	db "select request_id from audit_event where kind like 'artifact%'" | sort > "$E2E_DIR/audited-ids"
	local unaudited limited
	unaudited=$(comm -23 "$E2E_DIR/artifact-ids" "$E2E_DIR/audited-ids" | wc -l | tr -d ' ')
	limited=$(grep -c 'status=429' "$E2E_DIR/access.log" || true)
	[ "$added" -gt 0 ] && [ "$limited" = 0 ] && [ "$unaudited" = 0 ] ||
		{ echo "$build $side failed a check: added $added, $limited 429s, $unaudited unaudited" >&2; exit 1; }
	IFS=$'\t' read -r _ _ p95 p99 <<<"$wait_ms"
	budget=$(perl -e 'print(($ARGV[0] =~ /^[0-9.]+$/ && $ARGV[1] =~ /^[0-9.]+$/ && $ARGV[0] <= 100 && $ARGV[1] <= 250) ? "within" : "OVER")' "$p95" "$p99")

	flood=none
	[ "$side" = flood ] || return 0
	n302=$(jq '.Status["302"].N // 0' "$E2E_DIR/flood.json")
	flood=$(jq -r '"\(.Sent) starts at \(.Rate | floor)/s over \(.Seconds | . * 10 | floor / 10) s, errors \(.Errors), " +
		([.Status | to_entries[] | "\(.key) x\(.value.N) (p50 \(.value.P50) ms, p99 \(.value.P99) ms)"] | join(", "))' "$E2E_DIR/flood.json")
	local spans fresh flooded
	spans=$(perl -e 'print $ARGV[0] <= $ARGV[1] && $ARGV[2] >= $ARGV[1] + $ARGV[3] ? "yes" : "no"' "$flood_began" "$start" "$flood_ended" "$took")
	[ "$(db "select count(*) from sqlite_schema where name = 'identity_sign_in_state'")" = 0 ] ||
		{ echo "$build has identity_sign_in_state after the flood" >&2; exit 1; }
	[ "$spans" = yes ] && [ "$(jq .Errors "$E2E_DIR/flood.json")" = 0 ] && [ "$n302" = "$(jq .Sent "$E2E_DIR/flood.json")" ] ||
		{ echo "$build flood failed a check (spans the install: $spans): $flood" >&2; exit 1; }
	fresh=$(signin 10.0.0.99)
	flooded=$(signin "$SRC")
	flood="$flood; Dex sign-in from a fresh source: $fresh; from $SRC: $flooded"
	[ "$fresh" = "start 302, me dex1:alice" ] && [ "$flooded" = "start 302, me dex1:alice" ] ||
		{ echo "$build: a sign-in after the flood failed: $flood" >&2; exit 1; }
}

say "Rounds: four sides each, in an order that rotates each round"
printf 'round\tbuild\tside\tload\tseconds\tcommit_wait_n/p50/p95/p99\tbudget\tcpu\tflood\n' > "$E2E_DIR/rounds.tsv"
SIDES=(trunk:quiet trunk:flood branch:quiet branch:flood)
for round in $(seq 1 "$ROUNDS"); do
	for i in 0 1 2 3; do
		IFS=: read -r build side <<<"${SIDES[$(((i + round - 1) % 4))]}"
		load=$(uptime | sed 's/.*load averages*: //')
		run "$build" "$side"
		printf -v "took_${build}_$side" '%s' "$took"
		printf -v "added_${build}_$side" '%s' "$added"
		printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$round" "$build" "$side" "$load" "$took" "$(echo "$wait_ms" | tr '\t' '/')" "$budget" "$cpu" "$flood" >> "$E2E_DIR/rounds.tsv"
		echo "round $round $build $side: ${took}s, added $added, commit wait n/p50/p95/p99 ms $(echo "$wait_ms" | tr '\t' '/') ($budget section 8's budget), decant $cpu, load $load"
		[ "$side" = quiet ] || echo "  flood: $flood"
	done
	for build in trunk branch; do
		q=took_${build}_quiet f=took_${build}_flood aq=added_${build}_quiet af=added_${build}_flood
		[ "${!aq}" = "${!af}" ] || { echo "round $round $build: quiet added ${!aq} packages, flood ${!af}" >&2; exit 1; }
		ratio=$(perl -e 'printf "%.3f", $ARGV[0] / $ARGV[1]' "${!f}" "${!q}")
		echo "round $round $build: quiet ${!q}s, flood ${!f}s, ratio $ratio"
		printf 'ratio\t%s\t%s\t%s\n' "$round" "$build" "$ratio" >> "$E2E_DIR/rounds.tsv"
	done
done

# median prints the median of the numbers on stdin.
median() { sort -n | awk '{a[NR] = $1} END {print NR % 2 ? a[(NR + 1) / 2] : (a[NR / 2] + a[NR / 2 + 1]) / 2}'; }
verdict=passes
for build in trunk branch; do
	waits=$(awk -F'\t' -v b="$build" '$2 == b && $3 == "flood" {print $6}' "$E2E_DIR/rounds.tsv")
	# A percentile past the last bucket, such as >2500, counts as its lower bound, which is over
	# the budget.
	p95=$(cut -d/ -f3 <<<"$waits" | tr -d '>' | median)
	p99=$(cut -d/ -f4 <<<"$waits" | tr -d '>' | median)
	ratio=$(awk -F'\t' -v b="$build" '$1 == "ratio" && $3 == b {print $4}' "$E2E_DIR/rounds.tsv" | median)
	over=$(awk -F'\t' -v b="$build" '$2 == b && $3 == "flood" && $7 == "OVER"' "$E2E_DIR/rounds.tsv" | wc -l | tr -d ' ')
	box=$(perl -e 'print $ARGV[0] <= 100 && $ARGV[1] <= 250 && $ARGV[2] <= 1.5 ? "passes" : "FAILS"' "$p95" "$p99" "$ratio")
	say "$build flooded: commit wait p95 per round $(cut -d/ -f3 <<<"$waits" | paste -sd' ' -), median $p95 ms; p99 per round $(cut -d/ -f4 <<<"$waits" | paste -sd' ' -), median $p99 ms; $over of $ROUNDS runs over budget; install over its round's quiet run, median $ratio; the box $box"
	[ "$build" = trunk ] || verdict=$box
done
[ "$verdict" = passes ]
