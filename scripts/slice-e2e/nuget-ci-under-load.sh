#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# nuget-ci-under-load.sh measures a cold dotnet restore through decant while the npm and NuGet OSV
# bulk loads run together: P29's perf box. Each round restores lockfiles/nuget-restore, the third
# slice's prototype project, twice, alternating which goes first. Each side starts from an empty
# package folder and HTTP cache:
#
#   direct   straight to nuget.org, the baseline
#   decant   through decant serve, whose nuget-public reads nuget.org, with an empty gateway
#            cache. decant starts on a fresh copy of the database whose osv_ tables this script
#            cleared, so its first syncs bulk-load the npm and NuGet exports from data/osv-mirror
#            together while dotnet runs.
#
#	scripts/slice-e2e/nuget-ci-under-load.sh [rounds]     (default 5)
#
# nuget-public runs report-only, so no refusal ends the restore, and every request is still
# decided and audited. From decant's access log each round counts the gateway requests, the 401
# challenges that dotnet needs before it sends credentials, the packages, and the two feed
# requests and their times. After the restore, once both bulk loads have ended, the script asks
# for the feed page 20 times with the stored set that the restore left, and reports the p50 and
# p95 of curl's total time. A poller reads /debug/vars every 50 ms for the end of each bulk load.
# Rows go to $E2E_DIR/rounds.tsv and the summary to stdout.
E2E_DIR=${E2E_DIR:-data/slice-e2e-nuget-ci}
E2E_GW=${E2E_GW:-127.0.0.1:18780}
E2E_API=${E2E_API:-127.0.0.1:18781}
E2E_DEBUG=${E2E_DEBUG:-127.0.0.1:18782}
E2E_MIRROR=${E2E_MIRROR:-127.0.0.1:18784}
E2E_OSV_DB=$E2E_DIR/osv-cleared.db
E2E_NUGET=https://api.nuget.org/
export E2E_DIR E2E_GW E2E_API E2E_DEBUG E2E_OSV_DB E2E_NUGET
# shellcheck source=scripts/slice-e2e/lib.sh
source "$(dirname "$0")/lib.sh"
ROUNDS=${1:-5}
PROJECT=$PWD/scripts/slice-e2e/lockfiles/nuget-restore
FEED_TRIES=20
for e in npm NuGet; do
	[ -f "data/osv-mirror/$e/all.zip" ] || { echo "missing data/osv-mirror/$e: go run ./scripts/osv-mirror build -ecosystem $e" >&2; exit 1; }
done
nuget_setup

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

# runrestore SIDE CONFIG restores a fresh copy of the project with an empty package folder and
# HTTP cache, and sets took and nupkgs.
runrestore() {
	local side=$1 start
	rm -rf "${NUGW:?}/project"
	cp -R "$PROJECT" "$NUGW/project"
	start=$(now)
	dotnetin "$2" "$NUGW/project" > "$E2E_DIR/dotnet-$side.out"
	took=$(echo "$(now) - $start" | bc)
	nupkgs=$(find "$packages" -name '*.nupkg' | wc -l | tr -d ' ')
	[ "$status" = 0 ] || { echo "dotnet restore ($side) exited $status:" >&2; tail -20 "$E2E_DIR/dotnet-$side.out" >&2; exit 1; }
}

poll() {
	while :; do
		vars 2>/dev/null | jq -c --arg t "$(now)" '{t: ($t | tonumber), npm: (.findings_osv_sync_cycles.npm // 0), nuget: (.findings_osv_sync_cycles.nuget // 0)}' || true
		sleep 0.05
	done >> "$E2E_DIR/poll.jsonl"
}

# quantile Q prints the Q quantile of the numbers on stdin, interpolated between ranks.
quantile() { sort -n | awk -v q="$1" '{v[NR] = $1} END {r = 1 + q * (NR - 1); i = int(r); printf "%.1f", v[i] + (r - i) * (v[i + 1] - v[i])}'; }

decant_run() {
	scripts/slice-e2e/serve.sh -stop
	local logstart=1 start poller decides
	[ ! -f "$E2E_DIR/serve.log" ] || logstart=$(($(wc -l < "$E2E_DIR/serve.log") + 1))
	rm -f "$E2E_DIR/poll.jsonl"
	scripts/slice-e2e/serve.sh -fresh -nowait -osv "http://$E2E_MIRROR" > /dev/null
	nuget_settings
	api PUT /settings -d "$(api GET /settings | jq -c --arg r "$NREPO" '.report_only = {($r): true}')" > /dev/null
	poll &
	poller=$!
	pids+=("$poller")
	start=$(now)
	runrestore decant ci-a
	for _ in $(seq 1 1200); do
		[ "$(tail -1 "$E2E_DIR/poll.jsonl" | jq '[.npm, .nuget] | min')" -ge 1 ] && break
		sleep 0.1
	done
	kill "$poller"
	wait "$poller" 2>/dev/null || true
	npm_end=$(jq -s 'map(select(.npm >= 1)) | first.t // empty' "$E2E_DIR/poll.jsonl" | xargs -I{} echo "{} - $start" | bc)
	nuget_end=$(jq -s 'map(select(.nuget >= 1)) | first.t // empty' "$E2E_DIR/poll.jsonl" | xargs -I{} echo "{} - $start" | bc)
	tail -n "+$logstart" "$E2E_DIR/serve.log" | grep 'gateway request' | grep "path=/$NREPO/" > "$E2E_DIR/access.log" || true
	requests=$(wc -l < "$E2E_DIR/access.log" | tr -d ' ')
	challenges=$(grep -c 'status=401 ' "$E2E_DIR/access.log" || true)
	packages_got=$(grep 'path=[^ ]*\.nupkg ' "$E2E_DIR/access.log" | grep -vc 'status=401 ' || true)
	lists=$(grep 'path=[^ ]*/index\.json ' "$E2E_DIR/access.log" | grep 'v3-flatcontainer' | grep -vc 'status=401 ' || true)
	feed_ms=$(grep 'path=[^ ]*/v3/vulnerabilities/' "$E2E_DIR/access.log" | grep -v 'status=401 ' | grep -oE 'ms=[0-9.]+' | cut -d= -f2 | paste -sd/ -)
	statuses=$(grep -oE 'status=[0-9]+' "$E2E_DIR/access.log" | sort | uniq -c | awk '{printf "%s%s:%s", sep, $2, $1; sep=","}' | sed 's/status=//g')
	events=$(db "select kind || ':' || count(*) from audit_event where repo = '$NREPO' group by kind" | paste -sd, -)
	files=$(db "select count(*) from cache_artifact where repo = '$NREPO'")
	stored=$(db "select count(*) from cache_metadata where repo = '$NREPO'")
	stored_lists=$(db "select count(*) from cache_metadata where repo = '$NREPO' and ref like 'v3-flatcontainer/%/index.json'")
	stored_versions=0
	for blob in $(db "select blob from cache_metadata where repo = '$NREPO' and ref like 'v3-flatcontainer/%/index.json'"); do
		stored_versions=$((stored_versions + $(jq '.versions | length' "$E2E_DIR/blobs/sha256/${blob:0:2}/$blob")))
	done
	decides=$(vars | jq '.gateway.decide_calls')
	: > "$E2E_DIR/feed-ms"
	feed_account=ci-a
	for _ in $(seq 1 "$FEED_TRIES"); do
		curl -sSf -o /dev/null -w '%{time_total}\n' -u "$feed_account:$(token "$feed_account")" "$GW/$NREPO/v3/vulnerabilities/decant.json" | awk '{printf "%.1f\n", $1 * 1000}' >> "$E2E_DIR/feed-ms"
	done
	feed_decides=$(( ($(vars | jq '.gateway.decide_calls') - decides) / FEED_TRIES ))
	feed_p50=$(quantile 0.5 < "$E2E_DIR/feed-ms") feed_p95=$(quantile 0.95 < "$E2E_DIR/feed-ms")
	warned=$(db "select json_extract(detail, '$.warned') from audit_event where repo = '$NREPO' and kind = 'advisory_feed_served' order by rowid desc limit 1")
	gw_took=$took gw_nupkgs=$nupkgs
}

say "Setup: dotnet SDK $(DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 dotnet --version), $(grep -c '<PackageReference' "$PROJECT/nuget-restore.csproj") package references, $ROUNDS rounds, uptime: $(uptime)"
printf 'round\tside\tload\tseconds\tnupkgs\n' > "$E2E_DIR/rounds.tsv"
for round in $(seq 1 "$ROUNDS"); do
	order="direct decant"
	[ $((round % 2)) = 0 ] && order="decant direct"
	for side in $order; do
		load=$(uptime | sed 's/.*load averages*: //')
		if [ "$side" = direct ]; then
			runrestore direct direct
			direct_took=$took direct_nupkgs=$nupkgs
		else
			decant_run
		fi
		printf '%s\t%s\t%s\t%s\t%s\n' "$round" "$side" "$load" "$took" "$nupkgs" >> "$E2E_DIR/rounds.tsv"
		echo "round $round $side: ${took}s, load $load"
	done
	ratio=$(echo "scale=2; $gw_took / $direct_took" | bc)
	cat <<ROUND
round $round: direct ${direct_took}s, decant ${gw_took}s, ratio $ratio, packages in the package folder: direct $direct_nupkgs, decant $gw_nupkgs
  bulk loads ended ${npm_end:-never}s (npm) and ${nuget_end:-never}s (NuGet) into the decant run
  gateway requests $requests ($statuses): $challenges challenges, $lists version lists, $packages_got packages, feed index and page in $feed_ms ms
  events: $events; cache_artifact rows $files
  feed page with the stored set, after the bulk loads: p50 $feed_p50 ms, p95 $feed_p95 ms over $FEED_TRIES requests;
    $stored stored documents, $stored_lists version lists with $stored_versions versions, $feed_decides Decide calls per request, $warned versions warned
ROUND
	printf 'summary\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$round" "$direct_took" "$gw_took" "$ratio" "$requests" "$challenges" "$feed_p50" "$feed_p95" "$stored_versions" >> "$E2E_DIR/rounds.tsv"
done
