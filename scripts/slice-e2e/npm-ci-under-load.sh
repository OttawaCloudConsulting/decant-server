#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# npm-ci-under-load.sh measures npm ci through decant while a full OSV bulk load runs: P11's perf
# box. Each round runs npm ci on lockfiles/ci-load with an empty npm cache twice, alternating
# which goes first:
#
#   direct   straight to registry.npmjs.org, the baseline
#   decant   through decant serve in front of registry.npmjs.org, with an empty gateway cache.
#            decant starts on a fresh copy of the database whose osv_ tables this script
#            cleared, so its first OSV sync bulk-loads the whole export from data/osv-mirror
#            while npm ci runs.
#
#	scripts/slice-e2e/npm-ci-under-load.sh [rounds]     (default 5)
#
# The repository runs report-only: once the bulk load completes, the synced advisories block
# some lockfile versions, such as websocket-driver 0.7.5 (critical), and a refusal would end
# npm ci. Report-only still decides and audits every request, so the audit load is unchanged.
#
# Both sides run npm ci --prefer-online --ignore-scripts --no-audit --no-fund. A poller reads
# /debug/vars every 50 ms for the audit queue depth and the end of the bulk load. After each
# decant run the script checks that every artifact request in decant's access log has an
# audit_event row with its request ID, and that no request got a 503 from a full audit queue.
# The audit commit wait is the change in audit.commit_wait across the run, over the whole run
# and over the bulk load; percentiles interpolate inside the histogram's buckets. Rows go to
# $E2E_DIR/rounds.tsv and the summary to stdout.
E2E_DIR=${E2E_DIR:-data/slice-e2e-ci}
E2E_GW=${E2E_GW:-127.0.0.1:18380}
E2E_API=${E2E_API:-127.0.0.1:18381}
E2E_DEBUG=${E2E_DEBUG:-127.0.0.1:18382}
E2E_MIRROR=${E2E_MIRROR:-127.0.0.1:18384}
E2E_OSV_DB=$E2E_DIR/osv-cleared.db
export E2E_DIR E2E_GW E2E_API E2E_DEBUG E2E_OSV_DB
# shellcheck source=scripts/slice-e2e/lib.sh
source "$(dirname "$0")/lib.sh"
ROUNDS=${1:-5}
LOCK=scripts/slice-e2e/lockfiles/ci-load
[ -f data/osv-mirror/npm/all.zip ] || { echo "missing data/osv-mirror: go run ./scripts/osv-mirror build" >&2; exit 1; }

pids=()
cleanup() {
	scripts/slice-e2e/serve.sh -stop
	for p in ${pids[@]+"${pids[@]}"}; do kill "$p" 2>/dev/null || true; done
}
trap cleanup EXIT
trap 'exit 130' INT TERM

go build -o bin/osv-mirror ./scripts/osv-mirror
bin/osv-mirror serve -dir data/osv-mirror -addr "$E2E_MIRROR" > "$E2E_DIR/osv-mirror.log" 2>&1 &
pids+=($!)
cp "${BENCH_OSV_DB:-data/osv/live.db}" "$E2E_OSV_DB"
sqlite3 "$E2E_OSV_DB" "DELETE FROM osv_state; DELETE FROM osv_advisory; DELETE FROM osv_affected; DELETE FROM osv_defective; DELETE FROM osv_defective_package; VACUUM"
echo "cleared the osv_ tables of a copy of ${BENCH_OSV_DB:-data/osv/live.db}: $(sqlite3 "$E2E_OSV_DB" "select count(*) from osv_advisory") advisories left"

W=$(cd "$E2E_DIR" && pwd)/npm
# prep replaces the last run's project and npm cache with a fresh copy of the lockfile project.
# Deleting 2,300 installed packages takes seconds, so it runs before decant starts.
prep() {
	rm -rf "$W"
	mkdir -p "$W/project"
	cp "$LOCK/package.json" "$LOCK/package-lock.json" "$W/project/"
}

# runci SIDE REGISTRY [TOKEN] runs npm ci in the project that prep made and sets took and added.
runci() {
	local side=$1 registry=$2 token=${3:-}
	{
		printf 'registry=%s\nupdate-notifier=false\ncache=%s/cache\n' "$registry" "$W"
		[ -z "$token" ] || printf '//%s/%s/:_authToken=%s\n' "$E2E_GW" "$REPO" "$token"
	} > "$W/npmrc"
	chmod 600 "$W/npmrc"
	local start status=0
	start=$(now)
	(cd "$W/project" && NPM_CONFIG_USERCONFIG="$W/npmrc" NPM_CONFIG_GLOBALCONFIG=/dev/null \
		npm ci --prefer-online --ignore-scripts --no-audit --no-fund) > "$E2E_DIR/npm-$side.out" 2>&1 || status=$?
	took=$(echo "$(now) - $start" | bc)
	added=$(grep -oE 'added [0-9]+ packages' "$E2E_DIR/npm-$side.out" | grep -oE '[0-9]+' || echo 0)
	[ "$status" = 0 ] || { echo "npm ci ($side) exited $status:" >&2; tail -20 "$E2E_DIR/npm-$side.out" >&2; exit 1; }
}

# poll samples /debug/vars every 50 ms into $E2E_DIR/poll.jsonl: time, queue depth, sync cycles,
# and the commit wait histogram.
poll() {
	while :; do
		vars 2>/dev/null | jq -c --arg t "$(now)" '{t: ($t | tonumber), depth: .audit.queue_depth, syncs: (.findings_osv_sync_cycles.npm // 0), wait: .audit.commit_wait.buckets}' || true
		sleep 0.05
	done >> "$E2E_DIR/poll.jsonl"
}

decant_run() {
	scripts/slice-e2e/serve.sh -stop
	prep
	local logstart
	logstart=1
	[ ! -f "$E2E_DIR/serve.log" ] || logstart=$(($(wc -l < "$E2E_DIR/serve.log") + 1))
	rm -f "$E2E_DIR/poll.jsonl"
	scripts/slice-e2e/serve.sh -fresh -nowait -osv "http://$E2E_MIRROR" > /dev/null
	api PUT /settings -d "$(api GET /settings | jq -c --arg r "$REPO" '.report_only = {($r): true}')" > /dev/null
	poll &
	local poller=$!
	pids+=("$poller")
	local before
	before=$(vars | jq -c .audit.commit_wait.buckets)
	local start
	start=$(now)
	runci decant "$GW/$REPO/" "$(token ci-a)"
	kill "$poller"
	wait "$poller" 2>/dev/null || true
	local after
	after=$(vars | jq -c .audit.commit_wait.buckets)
	# The bulk load ends with the first sync cycle; the first sample that shows it bounds it.
	# npm ci starts about a second after decant, so the load overlaps all but that second.
	local loaded
	loaded=$(jq -s -c 'map(select(.syncs >= 1)) | first // empty' "$E2E_DIR/poll.jsonl")
	if [ -n "$loaded" ]; then
		load_end=$(echo "$loaded" | jq '.t' | xargs -I{} echo "{} - $start" | bc)
		during=$(pct "$before" "$(echo "$loaded" | jq -c .wait)")
	else
		load_end=never during=$'0\t-\t-\t-'
	fi
	whole=$(pct "$before" "$after")
	depth=$(jq -s 'map(.depth) | max' "$E2E_DIR/poll.jsonl")
	samples=$(wc -l < "$E2E_DIR/poll.jsonl" | tr -d ' ')

	tail -n "+$logstart" "$E2E_DIR/serve.log" > "$E2E_DIR/serve-run.log"
	grep 'msg="gateway request"\|INFO gateway request' "$E2E_DIR/serve-run.log" > "$E2E_DIR/access.log" || true
	grep -E 'path=[^ ]*\.tgz ' "$E2E_DIR/access.log" | grep -oE 'request_id=[0-9a-f]+' | cut -d= -f2 | sort > "$E2E_DIR/artifact-ids"
	db "select request_id from audit_event where kind like 'artifact%'" | sort > "$E2E_DIR/audited-ids"
	artifacts=$(wc -l < "$E2E_DIR/artifact-ids" | tr -d ' ')
	unaudited=$(comm -23 "$E2E_DIR/artifact-ids" "$E2E_DIR/audited-ids" | wc -l | tr -d ' ')
	statuses=$(grep -E 'path=[^ ]*\.tgz ' "$E2E_DIR/access.log" | grep -oE 'status=[0-9]+' | sort | uniq -c | awk '{printf "%s%s:%s", sep, $2, $1; sep=","}' | sed 's/status=//g')
	full=$(grep -c 'queue full' "$E2E_DIR/serve-run.log" || true)
	served=$(db "select count(*) from audit_event where kind = 'artifact_served'")
	refused=$(db "select count(*) from audit_event where kind = 'artifact_refused'")
	reasons=$(db "select reason || ':' || count(*) from audit_event where kind like 'artifact%' group by reason" | paste -sd, -)
	unenforced=$(db "select count(*) from audit_event where kind = 'artifact_served' and effect = 3 and enforced = 0")
	meta_mb=$(db "select round(sum(size) / 1e6, 1) from cache_metadata")
	art_mb=$(db "select round(sum(size) / 1e6, 1) from cache_artifact")
	gw_took=$took gw_added=$added
}

say "Setup: npm $(npm --version), $(jq '.packages | length - 1' "$LOCK/package-lock.json") lockfile packages, $ROUNDS rounds, uptime: $(uptime)"
printf 'round\tside\tload\tseconds\tadded\n' > "$E2E_DIR/rounds.tsv"
for round in $(seq 1 "$ROUNDS"); do
	order="direct decant"
	[ $((round % 2)) = 0 ] && order="decant direct"
	for side in $order; do
		load=$(uptime | sed 's/.*load averages*: //')
		if [ "$side" = direct ]; then
			prep
			runci direct https://registry.npmjs.org/
			direct_took=$took
			printf '%s\tdirect\t%s\t%s\t%s\n' "$round" "$load" "$took" "$added" >> "$E2E_DIR/rounds.tsv"
		else
			decant_run
			printf '%s\tdecant\t%s\t%s\t%s\n' "$round" "$load" "$gw_took" "$gw_added" >> "$E2E_DIR/rounds.tsv"
		fi
		echo "round $round $side: ${took}s, load $load"
	done
	ratio=$(echo "scale=2; $gw_took / $direct_took" | bc)
	cat <<ROUND
round $round: direct ${direct_took}s, decant ${gw_took}s, ratio $ratio, $gw_added packages added
  bulk load ended ${load_end}s into the decant run
  commit wait over the run (events, p50, p95, p99 ms): $whole
  commit wait during the bulk load:                     $during
  max queue depth $depth over $samples samples
  artifact requests $artifacts ($statuses), without an audit_event row: $unaudited; queue-full errors: $full
  events: $served served, $refused refused ($reasons); $unenforced served as report-only blocks
  bytes from upstream: packuments ${meta_mb} MB, tarballs ${art_mb} MB
ROUND
	printf 'summary\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$round" "$direct_took" "$gw_took" "$ratio" "$(echo "$whole" | tr '\t' '/')" "$(echo "$during" | tr '\t' '/')" "$depth" "$unaudited" "$full" >> "$E2E_DIR/rounds.tsv"
done
