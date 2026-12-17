#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# people-ci.sh measures a cold npm ci through decant with a person's own pull token: P46's perf
# box. Each round runs npm ci on lockfiles/ci-load twice, alternating which goes first:
#
#   service  with the service account ci-a's token, the baseline
#   person   with dex1:alice's pull token
#
# Two Dex containers, dex1 and dex2 as people.sh runs them, stay up for the whole script. Each
# run starts decant serve with both as providers on a fresh copy of data/osv/live.db, so the
# gateway cache is empty, and npm from an empty cache. Before npm starts, alice signs in through
# dex1 with curl and creates a pull token for npm-public, so both sides hold the same people and
# differ only in the token in the npmrc. npm-public runs report-only on both sides, because the
# synced advisories block some lockfile versions, such as websocket-driver 0.7.5. decant reads
# registry.npmjs.org itself, and its OSV source is data/osv-mirror, which adds one record to the
# copy, so no bulk load runs.
#
#	scripts/slice-e2e/people-ci.sh [rounds]     (default 5)
#
# After each run the script checks that no response was a 429, that every tarball request has an
# audit_event row, that every artifact event names the side's consumer, and that every person's
# event names the owner of its token, and after each round that both sides added the same
# packages. The commit wait is the change in audit.commit_wait across the npm ci, judged against
# section 8's budget of 100 ms at p95 and 250 ms at p99. Rows go to $E2E_DIR/rounds.tsv and the
# summary to stdout. E2E_DEX1_PORT and E2E_DEX2_PORT move the Dex containers.
E2E_DIR=${E2E_DIR:-data/slice-e2e-people-ci}
E2E_GW=${E2E_GW:-127.0.0.1:18580}
E2E_API=${E2E_API:-127.0.0.1:18581}
E2E_DEBUG=${E2E_DEBUG:-127.0.0.1:18582}
E2E_MIRROR=${E2E_MIRROR:-127.0.0.1:18584}
export E2E_DIR E2E_GW E2E_API E2E_DEBUG
# shellcheck source=scripts/slice-e2e/dex.sh
source "$(dirname "$0")/dex.sh"
ROUNDS=${1:-5}
LOCK=scripts/slice-e2e/lockfiles/ci-load
DEX1=${E2E_DEX1_PORT:-5571}
DEX2=${E2E_DEX2_PORT:-5572}
[ -f data/osv-mirror/npm/all.zip ] || { echo "missing data/osv-mirror: go run ./scripts/osv-mirror build" >&2; exit 1; }

mirror_pid=""
cleanup() {
	scripts/slice-e2e/serve.sh -stop
	[ -z "$mirror_pid" ] || kill "$mirror_pid" 2>/dev/null || true
	dex_stop_all
}
trap cleanup EXIT
trap 'exit 130' INT TERM

go build -o bin/osv-mirror ./scripts/osv-mirror
bin/osv-mirror serve -dir data/osv-mirror -addr "$E2E_MIRROR" > "$E2E_DIR/osv-mirror.log" 2>&1 &
mirror_pid=$!
dex_start dex1 "$DEX1" "$API/auth/dex1/callback" alice:devs
dex_start dex2 "$DEX2" "$API/auth/dex2/callback" bob:devs,ops
dex1=$(dex_provider dex1 '{"default_role":"developer"}')
dex2=$(dex_provider dex2 '{"roles_claim":"groups","role_map":{"ops":"security_analyst"},"default_role":"developer"}')
PROVIDERS="[$dex1,$dex2]"
W=$(cd "$E2E_DIR" && pwd)/npm

# run SIDE runs npm ci with ci-a's token (SIDE service) or alice's (SIDE person) through a fresh
# decant, and sets took and the summary fields that the round prints.
run() {
	local side=$1 logstart=1 before after start status=0 jar=$E2E_DIR/alice.jar
	scripts/slice-e2e/serve.sh -stop
	rm -rf "$W"
	mkdir -p "$W/project"
	cp "$LOCK/package.json" "$LOCK/package-lock.json" "$W/project/"
	[ ! -f "$E2E_DIR/serve.log" ] || logstart=$(($(wc -l < "$E2E_DIR/serve.log") + 1))
	scripts/slice-e2e/serve.sh -fresh -osv "http://$E2E_MIRROR" -providers "$PROVIDERS" > /dev/null
	for _ in $(seq 1 100); do [ "$(vars | jq .identity.provider_unavailable)" = 0 ] && break; sleep 0.1; done
	api PUT /settings -d "$(api GET /settings | jq -c --arg r "$REPO" '.report_only = {($r): true}')" > /dev/null
	rm -f "$jar"
	dex_sign_in dex1 alice "$API/auth/dex1/start" "$jar" > /dev/null
	(umask 077 && curl -sSf -b "$jar" -X POST "$API/me/tokens" -d "{\"purpose\":\"pull\",\"repositories\":[\"$REPO\"]}" | jq -r .secret > "$E2E_DIR/token-alice")
	{
		printf 'registry=%s/%s/\nupdate-notifier=false\ncache=%s/cache\n' "$GW" "$REPO" "$W"
		if [ "$side" = person ]; then a=alice; else a=ci-a; fi
		printf '//%s/%s/:_authToken=%s\n' "$E2E_GW" "$REPO" "$(token $a)"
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
	strangers=$(db "select count(*) from audit_event a left join identity_token t on t.id = a.credential_id
		where a.kind like 'artifact%' and (t.account_id is null or t.account_id != a.consumer_id)")
	want_consumer="ci-a 1 credential"
	[ "$side" = service ] || want_consumer="dex1:alice 2 credential"
	[ "$added" -gt 0 ] && [ "$limited" = 0 ] && [ "$unaudited" = 0 ] && [ "${consumers% x*}" = "$want_consumer" ] && [ "$strangers" = 0 ] ||
		{ echo "$side run failed a check: added $added, $limited 429s, $unaudited unaudited, consumers $consumers, $strangers events not the token owner's" >&2; exit 1; }
	IFS=$'\t' read -r _ _ p95 p99 <<<"$wait_ms"
	budget=$(perl -e 'print(($ARGV[0] =~ /^[0-9.]+$/ && $ARGV[1] =~ /^[0-9.]+$/ && $ARGV[0] <= 100 && $ARGV[1] <= 250) ? "within" : "OVER")' "$p95" "$p99")
}

say "Setup: npm $(npm --version), $(jq '.packages | length - 1' "$LOCK/package-lock.json") lockfile packages, $ROUNDS rounds, uptime: $(uptime)"
printf 'round\tside\tload\tseconds\trequests\tstatuses\ttgz_ms_p50/p95\tcommit_wait_n/p50/p95/p99\tbudget\tconsumers\n' > "$E2E_DIR/rounds.tsv"
over=0
for round in $(seq 1 "$ROUNDS"); do
	order="service person"
	[ $((round % 2)) = 0 ] && order="person service"
	for side in $order; do
		load=$(uptime | sed 's/.*load averages*: //')
		run "$side"
		if [ "$side" = service ]; then service_took=$took service_added=$added; else person_took=$took person_added=$added; fi
		[ "$budget" = within ] || over=$((over + 1))
		printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$round" "$side" "$load" "$took" "$requests" "$statuses" "$tgz_ms" "$(echo "$wait_ms" | tr '\t' '/')" "$budget" "$consumers" >> "$E2E_DIR/rounds.tsv"
		echo "round $round $side: ${took}s, $requests requests ($statuses), tarball ms p50/p95 $tgz_ms, commit wait n/p50/p95/p99 ms $(echo "$wait_ms" | tr '\t' '/') ($budget section 8's budget), $consumers, load $load"
	done
	ratio=$(echo "scale=3; $person_took / $service_took" | bc)
	[ "$person_added" = "$service_added" ] || { echo "round $round: service added $service_added packages, person $person_added" >&2; exit 1; }
	echo "round $round: service ${service_took}s, person ${person_took}s, ratio $ratio, $service_added packages added by each"
	printf 'summary\t%s\t%s\t%s\t%s\n' "$round" "$service_took" "$person_took" "$ratio" >> "$E2E_DIR/rounds.tsv"
done
say "Ratios, person over service: $(grep '^summary' "$E2E_DIR/rounds.tsv" | cut -f5 | sort -n | paste -sd' ' -); runs over section 8's commit wait budget: $over"
