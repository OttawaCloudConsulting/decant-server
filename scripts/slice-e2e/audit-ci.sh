#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# audit-ci.sh measures the audit commit wait of a cold npm ci during the npm OSV bulk load, on a
# full copy of a large audit table: P50's perf box. It also writes that table.
#
#	scripts/slice-e2e/audit-ci.sh template OUT
#	scripts/slice-e2e/audit-ci.sh migrate IN OUT
#	scripts/slice-e2e/audit-ci.sh ROUNDS SIDE=CHECKOUT:TEMPLATE...
#
# template writes the 1x template to OUT: a copy of data/osv/live.db (BENCH_OSV_DB), a database
# that decant serve created and never bootstrapped, with its osv_ tables cleared, as
# npm-ci-under-load.sh clears them, and then 90 days of a 20-person team's traffic from this
# checkout's seedaudit. A trunk checkout writes trunk's audit schema.
#
# migrate copies IN to OUT and runs this checkout's decant serve on OUT until the API answers,
# so the audit migrations that IN lacks run at startup, and prints how long startup took. The OSV
# source is unreachable then, so nothing else is written, and the copy is never bootstrapped.
#
# The third form runs each SIDE once per round, the order rotating by round. A run copies the
# side's TEMPLATE with cp, never cp -c, runs sync and waits 10 s. It then starts CHECKOUT's
# serve.sh on the copy, with the OSV source data/osv-mirror, whose cleared npm data the first sync
# bulk-loads while npm ci of lockfiles/ci-load runs from an empty npm cache with ci-a's token.
# npm-public is report-only, because the synced advisories block some of the lockfile's
# versions. A poller reads /debug/vars and the size of the -wal file every 50 ms. The commit wait
# is the change in audit.commit_wait across the npm ci; percentiles interpolate inside the
# histogram's buckets, and the counts over 100 and 250 ms are exact. After each run the script
# checks that every tarball request in decant's access log has an audit_event row. Rows go to
# $E2E_DIR/rounds.tsv, and a median and range per side to stdout.
E2E_DIR=${E2E_DIR:-data/slice-e2e-audit-ci}
E2E_GW=${E2E_GW:-127.0.0.1:19050}
E2E_API=${E2E_API:-127.0.0.1:19051}
E2E_DEBUG=${E2E_DEBUG:-127.0.0.1:19052}
E2E_MIRROR=${E2E_MIRROR:-127.0.0.1:19054}
# shellcheck source=scripts/slice-e2e/lib.sh disable=SC1091
source "$(dirname "$0")/lib.sh"
E2E_DIR=$(cd "$E2E_DIR" && pwd)
export E2E_DIR E2E_GW E2E_API E2E_DEBUG
ROOT=$(pwd)

case ${1:-} in
template)
	out=${2:?usage: audit-ci.sh template OUT}
	base=$E2E_DIR/template.db
	rm -f "$base" "$base-wal" "$base-shm"
	cp "${BENCH_OSV_DB:-data/osv/live.db}" "$base"
	[ "$(sqlite3 "$base" 'select count(*) from identity_bootstrap')" = 0 ] || { echo "the OSV database is bootstrapped" >&2; exit 1; }
	sqlite3 "$base" "DELETE FROM osv_state; DELETE FROM osv_advisory; DELETE FROM osv_affected; DELETE FROM osv_defective; DELETE FROM osv_defective_package; VACUUM"
	go build -o bin/seedaudit ./scripts/slice-e2e/seedaudit
	bin/seedaudit -db "$base"
	sqlite3 "$base" "PRAGMA wal_checkpoint(TRUNCATE)" > /dev/null
	rm -f "$base-wal" "$base-shm"
	mv "$base" "$out"
	echo "$out: $(stat -f %z "$out") bytes, audit schema version $(sqlite3 "$out" "select version from schema_version where owner = 'audit'")"
	sqlite3 "$out" "select kind, count(*) from audit_event group by kind order by 2 desc"
	exit 0 ;;
migrate)
	in=${2:?usage: audit-ci.sh migrate IN OUT} out=${3:?usage: audit-ci.sh migrate IN OUT}
	rm -f "$out" "$out-wal" "$out-shm"
	cp "$in" "$out"
	sync
	cat > "$E2E_DIR/migrate.json" <<CONFIG
{
  "listen": {"api": "$E2E_API", "gateway": "$E2E_GW", "debug": "$E2E_DEBUG"},
  "database": "$out",
  "blob_dir": "$E2E_DIR/migrate-blobs",
  "repositories": [{"id": "$REPO", "ecosystem": "npm", "upstream": "https://registry.npmjs.org"}],
  "osv": {"base_url": "http://127.0.0.1:9", "poll_interval": "1h"}
}
CONFIG
	go build -o bin/decant ./cmd/decant
	start=$(now)
	DECANT_BOOTSTRAP_TOKEN=$(openssl rand -hex 32) bin/decant serve -config "$E2E_DIR/migrate.json" 2> "$E2E_DIR/migrate.log" &
	pid=$!
	until curl -s -o /dev/null "$API/me"; do
		kill -0 "$pid" 2>/dev/null || { tail -5 "$E2E_DIR/migrate.log" >&2; exit 1; }
		sleep 0.1
	done
	echo "decant serve answered after $(echo "$(now) - $start" | bc) s on a copy of $in"
	kill "$pid"
	wait "$pid" 2>/dev/null || true
	sqlite3 "$out" "PRAGMA wal_checkpoint(TRUNCATE)" > /dev/null
	rm -rf "$out-wal" "$out-shm" "$E2E_DIR/migrate-blobs"
	echo "$out: $(stat -f %z "$out") bytes, audit schema version $(sqlite3 "$out" "select version from schema_version where owner = 'audit'")"
	exit 0 ;;
esac

ROUNDS=${1:?usage: audit-ci.sh ROUNDS SIDE=CHECKOUT:TEMPLATE...}
shift
SIDES=("$@")
[ ${#SIDES[@]} -gt 0 ] || { echo "usage: audit-ci.sh ROUNDS SIDE=CHECKOUT:TEMPLATE..." >&2; exit 2; }
LOCK=$ROOT/scripts/slice-e2e/lockfiles/ci-load
[ -f data/osv-mirror/npm/all.zip ] || { echo "missing data/osv-mirror: go run ./scripts/osv-mirror build" >&2; exit 1; }

checkout="" pids=()
stop() { [ -z "$checkout" ] || "$checkout/scripts/slice-e2e/serve.sh" -stop; }
cleanup() {
	stop
	for p in ${pids[@]+"${pids[@]}"}; do kill "$p" 2>/dev/null || true; done
}
trap cleanup EXIT
trap 'exit 130' INT TERM

go build -o bin/osv-mirror ./scripts/osv-mirror
bin/osv-mirror serve -dir data/osv-mirror -addr "$E2E_MIRROR" > "$E2E_DIR/osv-mirror.log" 2>&1 &
pids+=($!)
W=$E2E_DIR/npm

# run SIDE CHECKOUT TEMPLATE ROUND runs one npm ci and appends its row to rounds.tsv.
run() {
	local side=$1 template=$3 round=$4 logstart=1 status=0
	stop
	checkout=$2
	rm -rf "$W" "$E2E_DIR/decant.db" "$E2E_DIR/decant.db-wal" "$E2E_DIR/decant.db-shm" "$E2E_DIR/blobs" \
		"$E2E_DIR"/token-* "$E2E_DIR/admin-token" "$E2E_DIR/admin-password" "$E2E_DIR/poll.jsonl"
	mkdir -p "$W/project"
	cp "$LOCK/package.json" "$LOCK/package-lock.json" "$W/project/"
	[ ! -f "$E2E_DIR/serve.log" ] || logstart=$(($(wc -l < "$E2E_DIR/serve.log") + 1))
	cp "$template" "$E2E_DIR/decant.db"
	sync
	sleep 10
	local r0 started up
	r0=$(db "select coalesce(max(rowid), 0) from audit_event")
	started=$(now)
	"$checkout/scripts/slice-e2e/serve.sh" -nowait -osv "http://$E2E_MIRROR" > /dev/null
	up=$(echo "$(now) - $started" | bc)
	api PUT /settings -d "$(api GET /settings | jq -c --arg r "$REPO" '.report_only = {($r): true}')" > /dev/null
	(while :; do
		w=$(stat -f %z "$E2E_DIR/decant.db-wal" 2>/dev/null || echo 0)
		vars 2>/dev/null | jq -c --arg t "$(now)" --argjson w "$w" '{t: ($t | tonumber), wal: $w, depth: .audit.queue_depth, syncs: (.findings_osv_sync_cycles.npm // 0)}' || true
		sleep 0.05
	done >> "$E2E_DIR/poll.jsonl") &
	local poller=$!
	pids+=("$poller")
	(umask 077 && printf 'registry=%s/%s/\nupdate-notifier=false\ncache=%s/cache\n//%s/%s/:_authToken=%s\n' \
		"$GW" "$REPO" "$W" "$E2E_GW" "$REPO" "$(token ci-a)" > "$W/npmrc")
	local before after start took
	before=$(vars | jq -c .audit.commit_wait)
	start=$(now)
	(cd "$W/project" && NPM_CONFIG_USERCONFIG="$W/npmrc" NPM_CONFIG_GLOBALCONFIG=/dev/null \
		npm ci --prefer-online --ignore-scripts --no-audit --no-fund) > "$E2E_DIR/npm.out" 2>&1 || status=$?
	took=$(echo "$(now) - $start" | bc)
	after=$(vars | jq -c .audit.commit_wait)
	kill "$poller"
	wait "$poller" 2>/dev/null || true
	[ "$status" = 0 ] || { echo "npm ci ($side, round $round) exited $status:" >&2; tail -20 "$E2E_DIR/npm.out" >&2; exit 1; }
	local added b a whole mean gt100 gt250 depth wal loaded bulk_end
	added=$(grep -oE 'added [0-9]+ packages' "$E2E_DIR/npm.out" | grep -oE '[0-9]+' || echo 0)
	b=$(jq -c .buckets <<<"$before")
	a=$(jq -c .buckets <<<"$after")
	whole=$(pct "$b" "$a")
	mean=$(jq -rn --argjson x "$before" --argjson y "$after" '($y.sum_ms - $x.sum_ms) / ([$y.count - $x.count, 1] | max) * 100 | round / 100')
	over() {
		jq -rn --argjson x "$b" --argjson y "$a" --argjson ms "$1" \
			'[range(0; $x | length) | select($x[.].le_ms == "+Inf" or ($x[.].le_ms | tonumber) > $ms) | $y[.].count - $x[.].count] | add'
	}
	gt100=$(over 100)
	gt250=$(over 250)
	depth=$(jq -s 'map(.depth) | max' "$E2E_DIR/poll.jsonl")
	wal=$(jq -s 'map(.wal) | max / 1e6 * 10 | round / 10' "$E2E_DIR/poll.jsonl")
	loaded=$(jq -s -c 'map(select(.syncs >= 1)) | first // empty' "$E2E_DIR/poll.jsonl")
	bulk_end=never
	[ -z "$loaded" ] || bulk_end=$(echo "$(jq .t <<<"$loaded") - $start" | bc)

	tail -n "+$logstart" "$E2E_DIR/serve.log" | grep 'gateway request' > "$E2E_DIR/access.log" || true
	grep -E 'path=[^ ]*\.tgz ' "$E2E_DIR/access.log" | grep -oE 'request_id=[0-9a-f]+' | cut -d= -f2 | sort > "$E2E_DIR/artifact-ids"
	db "select request_id from audit_event where rowid > $r0 and kind like 'artifact%'" | sort > "$E2E_DIR/audited-ids"
	local artifacts unaudited full load1
	artifacts=$(wc -l < "$E2E_DIR/artifact-ids" | tr -d ' ')
	unaudited=$(comm -23 "$E2E_DIR/artifact-ids" "$E2E_DIR/audited-ids" | wc -l | tr -d ' ')
	full=$(tail -n "+$logstart" "$E2E_DIR/serve.log" | grep -c 'queue full' || true)
	load1=$(uptime | sed 's/.*load averages*: //' | cut -d' ' -f1)
	stop
	printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$side" "$round" "$load1" "$up" "$took" "$added" \
		"$whole" "$mean" "$gt100" "$gt250" "$depth" "$wal" "$artifacts" "$unaudited" "$full" "$bulk_end" >> "$E2E_DIR/rounds.tsv"
	echo "round $round $side: startup ${up}s, npm ci ${took}s, $added added; commit wait (n p50 p95 p99) $whole, mean $mean ms, over 100 ms $gt100, over 250 ms $gt250; queue depth $depth, WAL ${wal} MB; $artifacts tarballs, $unaudited unaudited, $full queue full; bulk load ended ${bulk_end}s in; load $load1"
}

say "Setup: npm $(npm --version), $ROUNDS rounds of ${SIDES[*]}, uptime: $(uptime)"
printf 'side\tround\tload1\tstartup_s\tnpm_s\tadded\tevents\tp50\tp95\tp99\tmean_ms\tover100\tover250\tmax_depth\tmax_wal_mb\ttarballs\tunaudited\tqueue_full\tbulk_end_s\n' > "$E2E_DIR/rounds.tsv"
n=${#SIDES[@]}
for round in $(seq 1 "$ROUNDS"); do
	for i in $(seq 0 $((n - 1))); do
		spec=${SIDES[$(((i + round - 1) % n))]}
		rest=${spec#*=}
		run "${spec%%=*}" "${rest%%:*}" "${rest#*:}" "$round"
	done
done

say "Median (range) per side over $ROUNDS rounds"
jq -Rrs '
	split("\n") | map(select(length > 0) | split("\t")) | .[0] as $h | .[1:] | map([$h, .] | transpose | map({(.[0]): .[1]}) | add)
	| group_by(.side)[] as $runs
	| def stat($c): [$runs[][$c] | ltrimstr(">") | tonumber] | sort as $v
		| "\($c) \($v[(($v | length) - 1) / 2 | floor]) (\($v[0]) to \($v[-1]))";
	"\($runs[0].side): " + ([stat("p50"), stat("p95"), stat("p99"), stat("mean_ms"), stat("over100"), stat("over250"),
		stat("max_wal_mb"), stat("npm_s"), stat("startup_s"), stat("unaudited"), stat("queue_full")] | join(", "))' "$E2E_DIR/rounds.tsv"
