#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# pip-ci-under-load.sh measures a cold-cache pip download through decant while the npm and PyPI
# OSV bulk loads run together: P18's perf box. Each round runs
#
#	pip download --no-deps -r lockfiles/pip-load/requirements.txt
#
# with no pip cache twice, alternating which goes first:
#
#   direct   straight to pypi.org and files.pythonhosted.org, the baseline
#   decant   through decant serve, whose pypi-public reads the same two hosts, with an empty
#            gateway cache. decant starts on a fresh copy of the database whose osv_ tables this
#            script cleared, so its first syncs bulk-load the npm and PyPI exports from
#            data/osv-mirror together while pip runs.
#
#	DECANT_PYTHON=<Python 3.12.0 with pip 26.2.1> scripts/slice-e2e/pip-ci-under-load.sh [rounds]
#
# Rounds default to 5. pypi-public runs report-only: once the bulk loads complete, the synced
# advisories block some pinned versions, and a refusal would end pip. Report-only still decides
# and audits every request, so the audit load is unchanged.
#
# A poller reads /debug/vars every 50 ms for the audit queue depth and the end of both bulk
# loads, which is the first sample after both ecosystems' first sync. After each decant run the
# script checks that every file request in decant's access log has an audit_event row with its
# request ID, and that no request got a 503 from a full audit queue. The audit commit wait is the
# change in audit.commit_wait across the run, over the whole run and over the bulk loads;
# percentiles interpolate inside the histogram's buckets, as in npm-ci-under-load.sh. Rows go to
# $E2E_DIR/rounds.tsv and the summary to stdout.
E2E_DIR=${E2E_DIR:-data/slice-e2e-pip-ci}
E2E_GW=${E2E_GW:-127.0.0.1:18480}
E2E_API=${E2E_API:-127.0.0.1:18481}
E2E_DEBUG=${E2E_DEBUG:-127.0.0.1:18482}
E2E_MIRROR=${E2E_MIRROR:-127.0.0.1:18484}
E2E_OSV_DB=$E2E_DIR/osv-cleared.db
E2E_PYPI=https://pypi.org/
export E2E_DIR E2E_GW E2E_API E2E_DEBUG E2E_OSV_DB E2E_PYPI
# shellcheck source=scripts/slice-e2e/lib.sh
source "$(dirname "$0")/lib.sh"
ROUNDS=${1:-5}
LOCK=$PWD/scripts/slice-e2e/lockfiles/pip-load/requirements.txt
for e in npm PyPI; do
	[ -f "data/osv-mirror/$e/all.zip" ] || { echo "missing data/osv-mirror/$e: go run ./scripts/osv-mirror build -ecosystem $e" >&2; exit 1; }
done
pip_setup

pids=()
cleanup() {
	scripts/slice-e2e/serve.sh -stop
	for p in ${pids[@]+"${pids[@]}"}; do kill "$p" 2>/dev/null || true; done
	rm -rf "$OUT"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

go build -o bin/osv-mirror ./scripts/osv-mirror
bin/osv-mirror serve -dir data/osv-mirror -addr "$E2E_MIRROR" > "$E2E_DIR/osv-mirror.log" 2>&1 &
pids+=($!)
cp "${BENCH_OSV_DB:-data/osv/live.db}" "$E2E_OSV_DB"
sqlite3 "$E2E_OSV_DB" "DELETE FROM osv_state; DELETE FROM osv_advisory; DELETE FROM osv_affected; DELETE FROM osv_defective; DELETE FROM osv_defective_package; VACUUM"
echo "cleared the osv_ tables of a copy of ${BENCH_OSV_DB:-data/osv/live.db}: $(sqlite3 "$E2E_OSV_DB" "select count(*) from osv_advisory") advisories left"

runpip() {
	local side=$1 index=$2 start status=0
	rm -rf "${PIPW:?}/run"
	mkdir -p "$PIPW/run"
	start=$(now)
	(cd "$PIPW/run" && HOME=$PIPW/home PIP_CONFIG_FILE=/dev/null PIP_INDEX_URL=$index PIP_NO_CACHE_DIR=1 \
		PIP_NO_INPUT=1 PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_KEYRING_PROVIDER=disabled \
		"$DECANT_PYTHON" -I -m pip download --no-deps -r "$LOCK") > "$E2E_DIR/pip-$side.out" 2>&1 || status=$?
	took=$(echo "$(now) - $start" | bc)
	saved=$(find "$PIPW/run" -type f | wc -l | tr -d ' ')
	[ "$status" = 0 ] || { echo "pip download ($side) exited $status:" >&2; tail -20 "$E2E_DIR/pip-$side.out" >&2; exit 1; }
}

poll() {
	while :; do
		vars 2>/dev/null | jq -c --arg t "$(now)" '{t: ($t | tonumber), depth: .audit.queue_depth, npm: (.findings_osv_sync_cycles.npm // 0), pypi: (.findings_osv_sync_cycles.pypi // 0), wait: .audit.commit_wait.buckets}' || true
		sleep 0.05
	done >> "$E2E_DIR/poll.jsonl"
}

decant_run() {
	scripts/slice-e2e/serve.sh -stop
	local logstart=1
	[ ! -f "$E2E_DIR/serve.log" ] || logstart=$(($(wc -l < "$E2E_DIR/serve.log") + 1))
	rm -f "$E2E_DIR/poll.jsonl"
	scripts/slice-e2e/serve.sh -fresh -nowait -osv "http://$E2E_MIRROR" > /dev/null
	api PUT /settings -d "$(api GET /settings | jq -c --arg r "$PREPO" '.report_only = {($r): true}')" > /dev/null
	poll &
	local poller=$!
	pids+=("$poller")
	local before start after loaded
	before=$(vars | jq -c .audit.commit_wait.buckets)
	start=$(now)
	runpip decant "http://__token__:$(token ci-a)@$E2E_GW/$PREPO/simple/"
	kill "$poller"
	wait "$poller" 2>/dev/null || true
	after=$(vars | jq -c .audit.commit_wait.buckets)
	loaded=$(jq -s -c 'map(select(.npm >= 1 and .pypi >= 1)) | first // empty' "$E2E_DIR/poll.jsonl")
	npm_end=$(jq -s 'map(select(.npm >= 1)) | first.t // empty' "$E2E_DIR/poll.jsonl" | xargs -I{} echo "{} - $start" | bc)
	pypi_end=$(jq -s 'map(select(.pypi >= 1)) | first.t // empty' "$E2E_DIR/poll.jsonl" | xargs -I{} echo "{} - $start" | bc)
	if [ -n "$loaded" ]; then
		during=$(pct "$before" "$(echo "$loaded" | jq -c .wait)")
	else
		during=$'0\t-\t-\t-'
	fi
	whole=$(pct "$before" "$after")
	depth=$(jq -s 'map(.depth) | max' "$E2E_DIR/poll.jsonl")
	samples=$(wc -l < "$E2E_DIR/poll.jsonl" | tr -d ' ')

	tail -n "+$logstart" "$E2E_DIR/serve.log" > "$E2E_DIR/serve-run.log"
	grep 'msg="gateway request"\|INFO gateway request' "$E2E_DIR/serve-run.log" > "$E2E_DIR/access.log" || true
	grep -E "path=/$PREPO/files/" "$E2E_DIR/access.log" | grep -oE 'request_id=[0-9a-f]+' | cut -d= -f2 | sort > "$E2E_DIR/artifact-ids"
	db "select request_id from audit_event where kind like 'artifact%'" | sort > "$E2E_DIR/audited-ids"
	artifacts=$(wc -l < "$E2E_DIR/artifact-ids" | tr -d ' ')
	unaudited=$(comm -23 "$E2E_DIR/artifact-ids" "$E2E_DIR/audited-ids" | wc -l | tr -d ' ')
	statuses=$(grep -E "path=/$PREPO/files/" "$E2E_DIR/access.log" | grep -oE 'status=[0-9]+' | sort | uniq -c | awk '{printf "%s%s:%s", sep, $2, $1; sep=","}' | sed 's/status=//g')
	full=$(grep -c 'queue full' "$E2E_DIR/serve-run.log" || true)
	served=$(db "select count(*) from audit_event where kind = 'artifact_served'")
	refused=$(db "select count(*) from audit_event where kind = 'artifact_refused'")
	reasons=$(db "select reason || ':' || count(*) from audit_event where kind like 'artifact%' group by reason" | paste -sd, -)
	unenforced=$(db "select count(*) from audit_event where kind = 'artifact_served' and effect = 3 and enforced = 0")
	meta_mb=$(db "select round(sum(size) / 1e6, 1) from cache_metadata")
	art_mb=$(db "select round(sum(size) / 1e6, 1) from cache_artifact")
	gw_took=$took gw_saved=$saved
}

say "Setup: $("$DECANT_PYTHON" -I -m pip --version | cut -d' ' -f1-2), $(grep -c '==' "$LOCK") pinned packages, $ROUNDS rounds, uptime: $(uptime)"
printf 'round\tside\tload\tseconds\tsaved\n' > "$E2E_DIR/rounds.tsv"
for round in $(seq 1 "$ROUNDS"); do
	order="direct decant"
	[ $((round % 2)) = 0 ] && order="decant direct"
	for side in $order; do
		load=$(uptime | sed 's/.*load averages*: //')
		if [ "$side" = direct ]; then
			runpip direct https://pypi.org/simple/
			direct_took=$took direct_saved=$saved
			printf '%s\tdirect\t%s\t%s\t%s\n' "$round" "$load" "$took" "$saved" >> "$E2E_DIR/rounds.tsv"
		else
			decant_run
			printf '%s\tdecant\t%s\t%s\t%s\n' "$round" "$load" "$gw_took" "$gw_saved" >> "$E2E_DIR/rounds.tsv"
		fi
		echo "round $round $side: ${took}s, load $load"
	done
	ratio=$(echo "scale=2; $gw_took / $direct_took" | bc)
	cat <<ROUND
round $round: direct ${direct_took}s, decant ${gw_took}s, ratio $ratio, files saved: direct $direct_saved, decant $gw_saved
  bulk loads ended ${npm_end:-never}s (npm) and ${pypi_end:-never}s (PyPI) into the decant run
  commit wait over the run (events, p50, p95, p99 ms): $whole
  commit wait during the bulk loads:                    $during
  max queue depth $depth over $samples samples
  file requests $artifacts ($statuses), without an audit_event row: $unaudited; queue-full errors: $full
  events: $served served, $refused refused ($reasons); $unenforced served as report-only blocks
  bytes from upstream: project documents ${meta_mb} MB, files ${art_mb} MB
ROUND
	printf 'summary\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$round" "$direct_took" "$gw_took" "$ratio" "$(echo "$whole" | tr '\t' '/')" "$(echo "$during" | tr '\t' '/')" "$depth" "$unaudited" "$full" >> "$E2E_DIR/rounds.tsv"
done
