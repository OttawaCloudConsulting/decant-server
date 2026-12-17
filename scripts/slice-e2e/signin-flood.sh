#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# signin-flood.sh measures a cold npm ci through decant beside a flood of failed sign-ins: P47's
# perf box. Each round runs npm ci of lockfiles/ci-load twice, alternating which goes first, with
# quiet first in round 1:
#
#   quiet  no sign-ins, the baseline
#   flood  wrong passwords at 100 per second for the whole install: 10 per second from each of 10
#          sources, 10.0.0.1 to 10.0.0.10
#
# The flood comes from the trusted peer 127.0.0.1, which names each attempt's source in
# X-Forwarded-For, as slice 4's P37 scenario C did, because every client of xffproxy is ::1. Each
# attempt names an account that does not exist, so each one below its source's limit costs a full
# password hash and an audit write, as much as any failed sign-in costs, and none locks an
# account. A source passes its limit after 20 failures, in its first 2 seconds, so the flood's
# first 200 attempts reach the hash, and every later one gets 429. One curl per source sends its
# attempts, and the script stops them once npm ci ends. curl's --rate spaces transfers a few
# milliseconds wider than it is asked to, so each curl asks for 11 per second to hold about 10, and
# the script measures the rate that the flood held.
#
# Each run starts decant serve with 127.0.0.1/32 trusted on a fresh copy of data/osv/live.db, so
# the gateway cache, the source counts and the audit table hold nothing from an earlier run, and
# npm from an empty cache with the service account ci-a's token. npm-public runs report-only,
# because synced advisories block some lockfile versions, such as websocket-driver 0.7.5. decant
# reads registry.npmjs.org itself, and its OSV source is data/osv-mirror.
#
#	scripts/slice-e2e/signin-flood.sh [rounds]     (default 5)
#
# After each run the script checks that npm exited 0, that no gateway response was a 429, and that
# every tarball request has an audit_event row naming ci-a. After a flood run it checks that the
# flood began before npm ci and ended after it, held 95 to 105 attempts per second, got 401 for
# exactly 200 attempts and 429 for every other one, that sign_in_limited counted the 429s, and
# that audit_event gained 200 sign_in_failed events. The commit wait is the change in
# audit.commit_wait across the npm ci, judged against section 8's budget of 100 ms at p95 and
# 250 ms at p99. The script exits nonzero when the median of the rounds' ratios, flood over quiet,
# is above 1.5, or any flood run's commit wait is over that budget. Rows go to
# $E2E_DIR/rounds.tsv and the summary to stdout.
E2E_DIR=${E2E_DIR:-data/slice-e2e-signin-flood}
E2E_GW=${E2E_GW:-127.0.0.1:18580}
E2E_API=${E2E_API:-127.0.0.1:18581}
E2E_DEBUG=${E2E_DEBUG:-127.0.0.1:18582}
E2E_MIRROR=${E2E_MIRROR:-127.0.0.1:18584}
export E2E_DIR E2E_GW E2E_API E2E_DEBUG
# shellcheck source=scripts/slice-e2e/lib.sh disable=SC1091
source "$(dirname "$0")/lib.sh"
ROUNDS=${1:-5}
LOCK=scripts/slice-e2e/lockfiles/ci-load
SOURCES=10
RATE=11
[ -f data/osv-mirror/npm/all.zip ] || { echo "missing data/osv-mirror: go run ./scripts/osv-mirror build" >&2; exit 1; }

mirror_pid=""
flood_pids=()
# flood_stop stops the flood's senders, if they run, and sets flood_ended.
flood_stop() {
	[ ${#flood_pids[@]} -gt 0 ] || return 0
	kill "${flood_pids[@]}" 2>/dev/null || true
	wait "${flood_pids[@]}" 2>/dev/null || true
	flood_pids=()
	flood_ended=$(now)
}
cleanup() {
	flood_stop
	scripts/slice-e2e/serve.sh -stop
	[ -z "$mirror_pid" ] || kill "$mirror_pid" 2>/dev/null || true
}
trap cleanup EXIT
trap 'exit 130' INT TERM

go build -o bin/osv-mirror ./scripts/osv-mirror
bin/osv-mirror serve -dir data/osv-mirror -addr "$E2E_MIRROR" > "$E2E_DIR/osv-mirror.log" 2>&1 &
mirror_pid=$!
for _ in $(seq 1 50); do grep -q '^serving ' "$E2E_DIR/osv-mirror.log" && break; sleep 0.1; done
W=$(cd "$E2E_DIR" && pwd)/npm
(umask 077 && jq -nc --arg p "$(openssl rand -hex 16)" '{name: "nobody", password: $p}' > "$E2E_DIR/flood.json")
# One curl configuration per source: 6,000 attempts, about 10 minutes.
for n in $(seq 1 "$SOURCES"); do
	awk -v url="http://$E2E_API/api/v1/sign-in" -v body="$E2E_DIR/flood.json" -v src="10.0.0.$n" 'BEGIN {
		for (i = 1; i <= 6000; i++) {
			if (i > 1) print "next"
			printf "url = \"%s\"\ndata = \"@%s\"\nheader = \"X-Forwarded-For: %s\"\noutput = \"/dev/null\"\nwrite-out = \"%%{stderr}%%{http_code} %%{time_total}\\n\"\n", url, body, src
		}
	}' > "$E2E_DIR/flood-$n.cfg"
done

# flood_start starts one curl per source in the background, each writing one line per attempt,
# its status and seconds, to $E2E_DIR/flood-<n>.out, and sets flood_began. The lines go to
# stderr, which curl does not buffer, so stopping a curl loses none of the lines it wrote.
flood_start() {
	local n
	for n in $(seq 1 "$SOURCES"); do
		curl -s --rate "$RATE/s" -K "$E2E_DIR/flood-$n.cfg" > /dev/null 2> "$E2E_DIR/flood-$n.out" &
		flood_pids+=($!)
	done
	flood_began=$(now)
}

# run SIDE runs npm ci with ci-a's token through a fresh decant, with the flood (SIDE flood) or
# without it (SIDE quiet), and sets took and the fields that the round prints.
run() {
	local side=$1 logstart=1 before after start status=0 limited_before n
	scripts/slice-e2e/serve.sh -stop
	rm -rf "$W"
	mkdir -p "$W/project"
	cp "$LOCK/package.json" "$LOCK/package-lock.json" "$W/project/"
	[ ! -f "$E2E_DIR/serve.log" ] || logstart=$(($(wc -l < "$E2E_DIR/serve.log") + 1))
	scripts/slice-e2e/serve.sh -fresh -osv "http://$E2E_MIRROR" -trusted 127.0.0.1/32 > /dev/null
	api PUT /settings -d "$(api GET /settings | jq -c --arg r "$REPO" '.report_only = {($r): true}')" > /dev/null
	(umask 077 && printf 'registry=%s/%s/\nupdate-notifier=false\ncache=%s/cache\n//%s/%s/:_authToken=%s\n' \
		"$GW" "$REPO" "$W" "$E2E_GW" "$REPO" "$(token ci-a)" > "$W/npmrc")
	limited_before=$(vars | jq .identity.sign_in_limited)
	for n in $(seq 1 "$SOURCES"); do : > "$E2E_DIR/flood-$n.out"; done
	[ "$side" = quiet ] || flood_start
	before=$(vars | jq -c .audit.commit_wait.buckets)
	start=$(now)
	(cd "$W/project" && NPM_CONFIG_USERCONFIG="$W/npmrc" NPM_CONFIG_GLOBALCONFIG=/dev/null \
		npm ci --prefer-online --ignore-scripts --no-audit --no-fund) > "$E2E_DIR/npm-$side.out" 2>&1 || status=$?
	took=$(echo "$(now) - $start" | bc)
	after=$(vars | jq -c .audit.commit_wait.buckets)
	[ "$side" = quiet ] || flood_stop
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
	tgz_ms=$(grep -oE 'ms=[0-9.]+' "$E2E_DIR/tgz.log" | cut -d= -f2 | sort -n | awk '{a[NR] = $1} END {printf "%s/%s", a[int((NR + 1) / 2)], a[int(NR * 0.95 + 0.5)]}')
	consumers=$(db "select consumer_id || ' ' || consumer_kind || ' x' || count(*) from audit_event where kind like 'artifact%' group by consumer_id, consumer_kind" | paste -sd, -)
	[ "$added" -gt 0 ] && [ "$limited" = 0 ] && [ "$unaudited" = 0 ] && [ "${consumers% x*}" = "ci-a 1" ] ||
		{ echo "$side run failed a check: added $added, $limited 429s, $unaudited unaudited, consumers $consumers" >&2; exit 1; }
	IFS=$'\t' read -r _ _ p95 p99 <<<"$wait_ms"
	budget=$(perl -e 'print(($ARGV[0] =~ /^[0-9.]+$/ && $ARGV[1] =~ /^[0-9.]+$/ && $ARGV[0] <= 100 && $ARGV[1] <= 250) ? "within" : "OVER")' "$p95" "$p99")

	flood="none"
	[ "$side" = quiet ] && return
	cat "$E2E_DIR"/flood-*.out | grep -E '^[0-9]{3} [0-9.]+$' > "$E2E_DIR/flood.out" || true
	local sent f401 f429 counted failed rate spans ms401 ms429
	sent=$(wc -l < "$E2E_DIR/flood.out" | tr -d ' ')
	f401=$(grep -c '^401 ' "$E2E_DIR/flood.out" || true)
	f429=$(grep -c '^429 ' "$E2E_DIR/flood.out" || true)
	counted=$(($(vars | jq .identity.sign_in_limited) - limited_before))
	failed=$(db "select count(*) from audit_event where kind = 'sign_in_failed'")
	rate=$(echo "scale=1; $sent / ($flood_ended - $flood_began)" | bc)
	spans=$(perl -e 'print $ARGV[0] <= $ARGV[1] && $ARGV[2] >= $ARGV[1] + $ARGV[3] ? "yes" : "no"' "$flood_began" "$start" "$flood_ended" "$took")
	ms401=$(grep '^401 ' "$E2E_DIR/flood.out" | cut -d' ' -f2 | sort -n | awk '{a[NR] = $1} END {printf "%.1f", a[int((NR + 1) / 2)] * 1000}')
	ms429=$(grep '^429 ' "$E2E_DIR/flood.out" | cut -d' ' -f2 | sort -n | awk '{a[NR] = $1} END {printf "%.1f", a[int((NR + 1) / 2)] * 1000}')
	flood="$sent attempts at $rate/s over the install (spans: $spans), 401 x$f401 (median ${ms401} ms), 429 x$f429 (median ${ms429} ms), sign_in_limited +$counted, sign_in_failed events $failed"
	# A sender stopped mid-attempt may leave one attempt per source that decant counted and curl
	# never printed.
	[ "$spans" = yes ] && [ "$(echo "$rate >= 95 && $rate <= 105" | bc)" = 1 ] && [ "$f401" = 200 ] && [ $((f401 + f429)) = "$sent" ] &&
		[ "$counted" -ge "$f429" ] && [ "$counted" -le $((f429 + SOURCES)) ] && [ "$failed" = 200 ] ||
		{ echo "flood run failed a check: $flood" >&2; exit 1; }
}

say "Setup: npm $(npm --version), $(jq '.packages | length - 1' "$LOCK/package-lock.json") lockfile packages, $ROUNDS rounds, flood from $SOURCES sources, each curl at --rate $RATE/s, $(sysctl -n hw.ncpu) cores, uptime: $(uptime)"
printf 'round\tside\tload\tseconds\trequests\ttgz_ms_p50/p95\tcommit_wait_n/p50/p95/p99\tbudget\tconsumers\tflood\n' > "$E2E_DIR/rounds.tsv"
over=0
for round in $(seq 1 "$ROUNDS"); do
	order="quiet flood"
	[ $((round % 2)) = 0 ] && order="flood quiet"
	for side in $order; do
		load=$(uptime | sed 's/.*load averages*: //')
		run "$side"
		if [ "$side" = quiet ]; then quiet_took=$took quiet_added=$added; else flood_took=$took flood_added=$added; fi
		[ "$side" = quiet ] || [ "$budget" = within ] || over=$((over + 1))
		printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$round" "$side" "$load" "$took" "$requests" "$tgz_ms" "$(echo "$wait_ms" | tr '\t' '/')" "$budget" "$consumers" "$flood" >> "$E2E_DIR/rounds.tsv"
		echo "round $round $side: ${took}s, $requests requests, tarball ms p50/p95 $tgz_ms, commit wait n/p50/p95/p99 ms $(echo "$wait_ms" | tr '\t' '/') ($budget section 8's budget), $consumers, load $load"
		[ "$side" = quiet ] || echo "  flood: $flood"
	done
	ratio=$(perl -e 'printf "%.3f", $ARGV[0] / $ARGV[1]' "$flood_took" "$quiet_took")
	[ "$flood_added" = "$quiet_added" ] || { echo "round $round: quiet added $quiet_added packages, flood $flood_added" >&2; exit 1; }
	echo "round $round: quiet ${quiet_took}s, flood ${flood_took}s, ratio $ratio, $quiet_added packages added by each"
	printf 'summary\t%s\t%s\t%s\t%s\n' "$round" "$quiet_took" "$flood_took" "$ratio" >> "$E2E_DIR/rounds.tsv"
done
ratios=$(awk -F'\t' '$1 == "summary" {printf "%.6f\n", $4 / $3}' "$E2E_DIR/rounds.tsv" | sort -n)
median=$(awk '{a[NR] = $1} END {print NR % 2 ? a[(NR + 1) / 2] : (a[NR / 2] + a[NR / 2 + 1]) / 2}' <<<"$ratios")
verdict=$(perl -e 'print $ARGV[0] <= 1.5 && $ARGV[1] == 0 ? "passes" : "FAILS"' "$median" "$over")
say "Ratios, flood over quiet: $(awk '{printf "%s%.3f", sep, $1; sep = " "}' <<<"$ratios"), median $(printf '%.3f' "$median"); flood runs over section 8's commit wait budget: $over; the box $verdict"
[ "$verdict" = passes ]
