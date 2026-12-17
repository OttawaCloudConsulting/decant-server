#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# maven-ci-under-load.sh measures a cold mvn -q package through decant while the npm and Maven OSV
# bulk loads run together: P28's perf box. Each round builds lockfiles/maven-package, a project
# with 20 pinned dependencies and one class, twice, alternating which goes first. Each side starts
# from an empty local repository, plugins included:
#
#   direct   straight to Maven Central, the baseline
#   decant   through decant serve, whose maven-central reads Maven Central, with an empty gateway
#            cache. decant starts on a fresh copy of the database whose osv_ tables this script
#            cleared, so its first syncs bulk-load the npm and Maven exports from data/osv-mirror
#            together while mvn runs.
#
#	scripts/slice-e2e/maven-ci-under-load.sh [rounds]     (default 5)
#
# maven-central runs report-only, so no refusal ends mvn, and every request is still decided and
# audited. From decant's access log each round counts the gateway requests, the 401 challenges
# that mvn needs before it sends credentials, and the .sha1 sidecar requests (M8). A poller reads
# /debug/vars every 50 ms for the end of each bulk load. A 429 from Maven Central to either side
# stops the script, since a throttled round measures Central. Rows go to $E2E_DIR/rounds.tsv and
# the summary to stdout.
E2E_DIR=${E2E_DIR:-data/slice-e2e-maven-ci}
E2E_GW=${E2E_GW:-127.0.0.1:18680}
E2E_API=${E2E_API:-127.0.0.1:18681}
E2E_DEBUG=${E2E_DEBUG:-127.0.0.1:18682}
E2E_MIRROR=${E2E_MIRROR:-127.0.0.1:18684}
E2E_OSV_DB=$E2E_DIR/osv-cleared.db
E2E_MAVEN=https://repo.maven.apache.org/maven2/
export E2E_DIR E2E_GW E2E_API E2E_DEBUG E2E_OSV_DB E2E_MAVEN
# shellcheck source=scripts/slice-e2e/lib.sh
source "$(dirname "$0")/lib.sh"
ROUNDS=${1:-5}
PROJECT=$PWD/scripts/slice-e2e/lockfiles/maven-package
for e in npm Maven; do
	[ -f "data/osv-mirror/$e/all.zip" ] || { echo "missing data/osv-mirror/$e: go run ./scripts/osv-mirror build -ecosystem $e" >&2; exit 1; }
done
maven_setup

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

# runmvn SIDE ACCOUNT builds a fresh copy of the project with an empty local repository and sets
# took and jars.
runmvn() {
	local side=$1 start status=0
	rm -rf "${MVNW:?}/repo-$side" "$MVNW/project"
	cp -R "$PROJECT" "$MVNW/project"
	start=$(now)
	(cd "$MVNW/project" && mvn -B -q -s "$MVNW/settings-$2.xml" -Dmaven.repo.local="$MVNW/repo-$side" package) > "$E2E_DIR/mvn-$side.out" 2>&1 || status=$?
	took=$(echo "$(now) - $start" | bc)
	jars=$(find "$MVNW/repo-$side" -name '*.jar' | wc -l | tr -d ' ')
	[ "$status" = 0 ] || { echo "mvn package ($side) exited $status:" >&2; tail -20 "$E2E_DIR/mvn-$side.out" >&2; exit 1; }
	! grep -q 'status 429\|Status: 429\|Too Many Requests' "$E2E_DIR/mvn-$side.out" || { echo "mvn ($side) met a 429 from Maven Central" >&2; exit 1; }
}

poll() {
	while :; do
		vars 2>/dev/null | jq -c --arg t "$(now)" '{t: ($t | tonumber), npm: (.findings_osv_sync_cycles.npm // 0), maven: (.findings_osv_sync_cycles.maven // 0)}' || true
		sleep 0.05
	done >> "$E2E_DIR/poll.jsonl"
}

decant_run() {
	scripts/slice-e2e/serve.sh -stop
	local logstart=1 start poller
	[ ! -f "$E2E_DIR/serve.log" ] || logstart=$(($(wc -l < "$E2E_DIR/serve.log") + 1))
	rm -f "$E2E_DIR/poll.jsonl"
	scripts/slice-e2e/serve.sh -fresh -nowait -osv "http://$E2E_MIRROR" > /dev/null
	maven_settings
	api PUT /settings -d "$(api GET /settings | jq -c --arg r "$MREPO" '.report_only = {($r): true}')" > /dev/null
	poll &
	poller=$!
	pids+=("$poller")
	start=$(now)
	runmvn decant ci-a
	kill "$poller"
	wait "$poller" 2>/dev/null || true
	npm_end=$(jq -s 'map(select(.npm >= 1)) | first.t // empty' "$E2E_DIR/poll.jsonl" | xargs -I{} echo "{} - $start" | bc)
	maven_end=$(jq -s 'map(select(.maven >= 1)) | first.t // empty' "$E2E_DIR/poll.jsonl" | xargs -I{} echo "{} - $start" | bc)
	tail -n "+$logstart" "$E2E_DIR/serve.log" | grep 'gateway request' | grep "path=/$MREPO/" > "$E2E_DIR/access.log" || true
	requests=$(wc -l < "$E2E_DIR/access.log" | tr -d ' ')
	challenges=$(grep -c 'status=401 ' "$E2E_DIR/access.log" || true)
	sidecars=$(grep 'path=[^ ]*\.sha1 ' "$E2E_DIR/access.log" | grep -vc 'status=401 ' || true)
	statuses=$(grep -oE 'status=[0-9]+' "$E2E_DIR/access.log" | sort | uniq -c | awk '{printf "%s%s:%s", sep, $2, $1; sep=","}' | sed 's/status=//g')
	throttled=$(tail -n "+$logstart" "$E2E_DIR/serve.log" | grep -c 'Too Many Requests' || true)
	[ "$throttled" = 0 ] || { echo "decant met a 429 from Maven Central" >&2; exit 1; }
	events=$(db "select kind || ':' || count(*) from audit_event where repo = '$MREPO' group by kind" | paste -sd, -)
	unenforced=$(db "select count(*) from audit_event where repo = '$MREPO' and effect = 3 and enforced = 0")
	files=$(db "select count(*) from cache_artifact where repo = '$MREPO'")
	gw_took=$took gw_jars=$jars
}

say "Setup: $(mvn -v | head -1 | cut -d' ' -f1-3) on Java $(mvn -v | sed -n 's/^Java version: \([^,]*\),.*/\1/p'), $(grep -c '<dependency>' "$PROJECT/pom.xml") pinned dependencies, $ROUNDS rounds, uptime: $(uptime)"
printf 'round\tside\tload\tseconds\tjars\n' > "$E2E_DIR/rounds.tsv"
for round in $(seq 1 "$ROUNDS"); do
	order="direct decant"
	[ $((round % 2)) = 0 ] && order="decant direct"
	for side in $order; do
		load=$(uptime | sed 's/.*load averages*: //')
		if [ "$side" = direct ]; then
			runmvn direct direct
			direct_took=$took direct_jars=$jars
		else
			decant_run
		fi
		printf '%s\t%s\t%s\t%s\t%s\n' "$round" "$side" "$load" "$took" "$jars" >> "$E2E_DIR/rounds.tsv"
		echo "round $round $side: ${took}s, load $load"
	done
	ratio=$(echo "scale=2; $gw_took / $direct_took" | bc)
	share=$(echo "scale=1; 100 * $sidecars / ($requests - $challenges)" | bc)
	cat <<ROUND
round $round: direct ${direct_took}s, decant ${gw_took}s, ratio $ratio, jars in the local repository: direct $direct_jars, decant $gw_jars
  bulk loads ended ${npm_end:-never}s (npm) and ${maven_end:-never}s (Maven) into the decant run
  gateway requests $requests ($statuses): $challenges challenges, $sidecars .sha1 sidecars, $share% of the rest
  events: $events; $unenforced served as report-only blocks; cache_artifact rows $files
ROUND
	printf 'summary\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$round" "$direct_took" "$gw_took" "$ratio" "$requests" "$challenges" "$sidecars" "$share" >> "$E2E_DIR/rounds.tsv"
done
