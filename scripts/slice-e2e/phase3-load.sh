#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# shellcheck disable=SC2153 # lib.sh, which shellcheck reads only with -x, sets REPO.
# phase3-load.sh runs P57's perf box: whether phase 3's UI reads and P48's start flood slow
# package requests past budget. Set BASELINE_DIR to alternate builds in phase rounds.
# The baseline's results go to $E2E_DIR/baseline.tsv. Only the current checkout is judged.
#
#	E2E_TEMPLATE=<1x template> scripts/slice-e2e/phase3-load.sh [rounds]     (default 5)
#
# E2E_TEMPLATE is the 1x audit template that audit-ci.sh template writes. The script first makes
# $E2E_DIR/template.db from it with audit-ci.sh migrate, so every migration that the template
# lacks runs once, and each run then starts at once on a cp of that file, never cp -c, after sync
# and a 10 s wait. One Dex container, dex1 (E2E_DEX1_PORT, default 5621), holds four of the
# template's people: dev000, dev001 and dev002 in the group devs, who are Developers, and dev003 in
# devs and ops, whom role_map makes a Security analyst. Each signs in through Dex at the start of
# every run, quiet or loaded, so both sides do the same setup. osv-mirror serves data/osv-mirror
# (E2E_MIRROR, default 127.0.0.1:19194) as the OSV source.
#
# By default uiload/ sends 10 reads a second (UI_RATE) from those four people on a
# ticker whether or not earlier reads have answered: each second 5 audit pages, 3 pulled views and
# 2 dashboard reads. The audit pages are each Developer's own first page, dev003's first page of
# ci-a's events and of semver's. The pulled views are each Developer's own. The dashboards take
# turns, blocks and fail-open in one second, and impact and exceptions in the next, so READS holds
# two seconds of reads. Every read must answer 200, and the load must start at least 95% of its
# rate's reads.
#
# Phase metadata measures the gateway's metadata latency with and without the UI read load, by
# bench-metadata.sh's method: fakeupstream (E2E_UP, default 127.0.0.1:19193) serves the same
# documents from data/npm and data/pypi, decant serves npm-public and pypi-public from it with a
# warm cache, and each round sends 20 alternating curl requests to each side for each document.
# decant runs on a copy of the template after its first npm and PyPI sync, so its findings are
# the mirror's and the UI's reads decide over real data, and the API's reads share the store's
# read pool with the gateway's findings reads. The two conditions alternate in each round, quiet
# first in odd rounds. The phase first reads each of READS once and prints what it answers, and
# checks that each audit page holds events and each pulled view versions. The box judges decant's
# own p50 per document: it fails when the median of its round p50s with the load is more than 1.5
# times the median without it. The added p50, decant's less fakeupstream's, is printed too.
#
# Phase rounds measures the audit commit wait and the time of a cold npm ci of lockfiles/ci-load,
# as audit-ci.sh does, with each side once per round, the order rotating, quiet first in round 1.
# Each run starts decant with serve.sh -nowait, whose first OSV sync bulk-loads the mirror's npm
# export into the copy while npm ci runs from an empty cache with ci-a's token, 127.0.0.1/32
# trusted, and npm-public report-only, because the synced advisories block some of the lockfile's
# versions. The loaded side adds the UI read load and P48's flood, 64 GET /api/v1/auth/dex1/start
# requests in flight from 10.0.0.1, which the trusted peer names in X-Forwarded-For. Both start
# before npm ci and stop after it. The quiet side has neither. SIDES (default "quiet loaded") may
# add ui, the UI read load alone, and flood, the flood alone, which find the limiter and are not
# judged. A poller reads /debug/vars and the size of the -wal file every 50 ms. The commit wait is
# the change in audit.commit_wait across the npm ci. decant's CPU is ps's cputime across it, and
# the 1-minute load is read before each run starts. Each run waits up to 90 s after its copy for
# the 1-minute load to fall below LOAD_GATE (default 8), then fails on timeout.
#
# After each run the script checks that npm exited 0 and asked decant for a tarball per package,
# that no gateway response was a 429, that every tarball request has an audit event, and that the
# bulk load completed after npm ci began, waiting after the install for one still running. After a
# run with load it checks that the load began before npm ci and ended after it, that the flood got
# only 302s and no transport error, and the UI load's reads. Each round checks that every side added
# the packages that quiet did. The head must stay below 100 ms median
# loaded p95 and 250 ms p99 in every loaded round. The median paired p95 increase must be at most
# 30 ms and the median loaded to quiet install ratio at most 1.5.
#
# PHASES (default "metadata rounds") picks the phases. Rows go to $E2E_DIR/rounds.tsv and
# $E2E_DIR/bench.tsv, and the summary to stdout. The script exits nonzero when a check or a box
# fails, and deletes its copies of the template on exit. It needs data/osv-mirror for npm and
# PyPI, the documents that bench-metadata.sh names, and Docker for Dex.
E2E_DIR=${E2E_DIR:-data/slice-e2e-phase3-load}
E2E_GW=${E2E_GW:-127.0.0.1:19190}
E2E_API=${E2E_API:-127.0.0.1:19191}
E2E_DEBUG=${E2E_DEBUG:-127.0.0.1:19192}
export E2E_DIR E2E_GW E2E_API E2E_DEBUG
# shellcheck source=scripts/slice-e2e/dex.sh disable=SC1091
source "$(dirname "$0")/dex.sh"
# shellcheck source=scripts/slice-e2e/role-matrix.sh disable=SC1091
source scripts/slice-e2e/role-matrix.sh
# npm runs in its project directory, so the paths in its configuration are absolute.
E2E_DIR=$(cd "$E2E_DIR" && pwd)
export E2E_DIR
TEMPLATE=${E2E_TEMPLATE:?set E2E_TEMPLATE to the 1x audit template that audit-ci.sh template writes}
[[ $TEMPLATE = /* ]] || TEMPLATE=$PWD/$TEMPLATE
ROUNDS=${1:-5}
PHASES=${PHASES:-metadata rounds}
SIDES=${SIDES:-quiet loaded}
LOAD_GATE=${LOAD_GATE:-8}
BASELINE_DIR=${BASELINE_DIR:-}
template=$E2E_DIR/template.db
UP=${E2E_UP:-127.0.0.1:19193}
MIRROR=${E2E_MIRROR:-127.0.0.1:19194}
DEX1=${E2E_DEX1_PORT:-5621}
RATE=${UI_RATE:-10}
if [ -n "${UI_TOUR:-}" ]; then RATE=measured; fi
INFLIGHT=64
SRC=10.0.0.1
LOCK=scripts/slice-e2e/lockfiles/ci-load
W=$E2E_DIR/npm
PAIRS=20
FULL=application/json
ABBREV=application/vnd.npm.install-v1+json
PIP="application/vnd.pypi.simple.v1+json, application/vnd.pypi.simple.v1+html; q=0.1, text/html; q=0.01"
DOCS="renovate:full renovate:abbreviated react:abbreviated is-number:full botocore:pypi numpy:pypi six:pypi"
PEOPLE="dex1:dev000 dex1:dev001 dex1:dev002 dex1:dev003"
READS=(
	"audit-own|dex1:dev000|/audit"
	"pulled-own|dex1:dev000|/pulled"
	"audit-own|dex1:dev001|/audit"
	"dashboard-blocks|dex1:dev003|/dashboards/blocks"
	"audit-ci-a|dex1:dev003|/audit?account=ci-a"
	"pulled-own|dex1:dev001|/pulled"
	"audit-own|dex1:dev002|/audit"
	"dashboard-fail-open|dex1:dev002|/dashboards/fail-open"
	"audit-semver|dex1:dev003|/audit?ecosystem=npm&package=semver"
	"pulled-own|dex1:dev002|/pulled"
	"audit-own|dex1:dev000|/audit"
	"pulled-own|dex1:dev000|/pulled"
	"audit-own|dex1:dev001|/audit"
	"dashboard-impact|dex1:dev003|/dashboards/impact"
	"audit-ci-a|dex1:dev003|/audit?account=ci-a"
	"pulled-own|dex1:dev001|/pulled"
	"audit-own|dex1:dev002|/audit"
	"dashboard-exceptions|dex1:dev002|/dashboards/exceptions"
	"audit-semver|dex1:dev003|/audit?ecosystem=npm&package=semver"
	"pulled-own|dex1:dev002|/pulled"
)
fails=0
for e in npm PyPI; do
	[ -f "data/osv-mirror/$e/all.zip" ] || { echo "missing data/osv-mirror/$e: go run ./scripts/osv-mirror build -ecosystem $e" >&2; exit 1; }
done
for doc in $DOCS; do
	name=${doc%%:*} variant=${doc##*:}
	case $variant in
	pypi) [ -f "data/pypi/simple/$name.json" ] && [ -f "data/pypi/pypi/$name.json" ] ||
		{ echo "missing data/pypi/*/$name.json: go run ./scripts/record-pypi-fixtures -out data/pypi $name" >&2; exit 1; } ;;
	*) [ -f "data/npm/$variant/$name.json" ] ||
		{ echo "missing data/npm/$variant/$name.json: go run ./scripts/record-npm-fixtures $([ "$variant" = abbreviated ] && echo '-abbreviated ')-out data/npm/$variant $name" >&2; exit 1; } ;;
	esac
done

pids=() load_pids=()
# unload stops the UI load and the flood with SIGTERM, so each writes its summary.
unload() {
	local p
	for p in ${load_pids[@]+"${load_pids[@]}"}; do kill -TERM "$p" 2>/dev/null || true; done
	for p in ${load_pids[@]+"${load_pids[@]}"}; do wait "$p" 2>/dev/null || true; done
	load_pids=()
}
cleanup() {
	unload
	scripts/slice-e2e/serve.sh -stop
	for p in ${pids[@]+"${pids[@]}"}; do kill "$p" 2>/dev/null || true; done
	dex_stop_all
	rm -f "$E2E_DIR"/decant.db* "$E2E_DIR"/template.db* "$E2E_DIR"/baseline.db* "$E2E_DIR/plan.tsv"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

go build -o bin/osv-mirror ./scripts/osv-mirror
go build -o bin/startflood ./scripts/slice-e2e/startflood
go build -o bin/uiload ./scripts/slice-e2e/uiload
go build -o bin/fakeupstream ./cmd/fakeupstream
say "Setup: npm $(npm --version), $ROUNDS rounds, phases $PHASES, $(git rev-parse --short HEAD), $RATE UI reads a second, $INFLIGHT starts in flight from $SRC, $(sysctl -n hw.ncpu) cores, uptime: $(uptime)"
if [ -n "$BASELINE_DIR" ]; then
	"$BASELINE_DIR/scripts/slice-e2e/audit-ci.sh" migrate "$TEMPLATE" "$E2E_DIR/baseline.db"
fi
scripts/slice-e2e/audit-ci.sh migrate "$TEMPLATE" "$template"
bin/osv-mirror serve -dir data/osv-mirror -addr "$MIRROR" > "$E2E_DIR/osv-mirror.log" 2>&1 &
pids+=($!)
for _ in $(seq 1 50); do grep -q '^serving ' "$E2E_DIR/osv-mirror.log" && break; sleep 0.1; done
dex_start dex1 "$DEX1" "$API/auth/dex1/callback" dev000:devs dev001:devs dev002:devs dev003:devs,ops
PROVIDERS="[$(dex_provider dex1 '{"roles_claim":"groups","role_map":{"ops":"security_analyst"},"default_role":"developer"}')]"

# fresh_copy stops decant and puts a new copy of the migrated template where serve.sh looks.
fresh_copy() {
	scripts/slice-e2e/serve.sh -stop
	rm -rf "$E2E_DIR"/decant.db* "$E2E_DIR/blobs" "$E2E_DIR"/token-* "$E2E_DIR"/admin-* "$E2E_DIR"/jar-* "$E2E_DIR/plan.tsv"
	cp "$template" "$E2E_DIR/decant.db"
	sync
	sleep 10
}

# discovered waits until decant has read dex1's discovery document.
discovered() {
	for _ in $(seq 100); do [ "$(api GET /providers | jq -r '.providers[0].available')" = true ] && return; sleep 0.1; done
	echo "decant did not discover dex1" >&2
	exit 1
}

# sign_in_people signs the four people in through Dex and writes the UI's plan, whose Cookie
# headers hold their sessions.
sign_in_people() {
	local p r label who path secret
	for p in $PEOPLE; do
		[ "$(matrix_sign_in "$p")" = 200 ] || { echo "$p did not sign in through dex1" >&2; exit 1; }
	done
	(
		umask 077
		for r in "${READS[@]}"; do
			IFS='|' read -r label who path <<<"$r"
			secret=$(awk '$6 == "__Host-decant_session" {print $7}' "$(matrix_jar "$who")")
			[ -n "$secret" ] || { echo "no session for $who" >&2; exit 1; }
			printf '%s\t__Host-decant_session=%s\t%s\n' "$label" "$secret" "$path"
		done > "$E2E_DIR/plan.tsv"
	)
}

# ui_start starts the UI read load, which writes its summary to $E2E_DIR/ui.json when it stops.
ui_start() {
	rm -f "$E2E_DIR/ui.json" "$E2E_DIR/tour-ready"
	if [ -n "${UI_TOUR:-}" ]; then
		node scripts/slice-e2e/phase3-ui-tour.mjs &
		local tour=$!
		load_pids+=("$tour")
		for _ in $(seq 300); do
			[ ! -f "$E2E_DIR/tour-ready" ] || return 0
			kill -0 "$tour" 2>/dev/null || break
			sleep 0.1
		done
		echo "Chrome tour failed to start" >&2
		return 1
	fi
	bin/uiload -api "$API" -plan "$E2E_DIR/plan.tsv" -rate "$RATE" -out "$E2E_DIR/ui.json" &
	load_pids+=($!)
}

ui_report() {
	local what=$1 rate others
	if [ -n "${UI_TOUR:-}" ]; then
		ui_line=$(jq -er '"\(.Sent) reads at \(.Rate) per second over \(.Seconds) s, visits per person \(.Visits), \(.Checks) checks and \(.Lookups) lookups"' "$E2E_DIR/ui.json")
		check "$what: four active browsers, no failed requests or page errors" "$(jq '.Sent > 0 and .Errors == 0 and (.Visits | length == 4 and min > 0)' "$E2E_DIR/ui.json")" true
		return
	fi
	ui_line=$(jq -r '"\(.Sent) reads at \(.Rate * 100 | round / 100)/s over \(.Seconds * 10 | round / 10) s, errors \(.Errors); " +
		([.Labels | to_entries[] | "\(.key) \(.value["200"].N // 0) (p50 \(.value["200"].P50 // "-") ms, p95 \(.value["200"].P95 // "-") ms)"] | join(", "))' "$E2E_DIR/ui.json")
	rate=$(jq '.Rate' "$E2E_DIR/ui.json")
	others=$(jq '.Errors + ([.Labels[] | to_entries[] | select(.key != "200") | .value.N] | add // 0)' "$E2E_DIR/ui.json")
	check "$what: every UI read answers 200" "$others" 0
	check "$what: the UI load starts at least 95% of $RATE reads a second" "$(echo "$rate >= 0.95 * $RATE" | bc)" 1
}

# fakeupstream_file prints where fakeupstream serves the document at path $1, with suffix $2.
fakeupstream_file() { printf '%s/%s%s' "$E2E_DIR/upstream" "${1//\//%2F}" "${2:-}"; }

# fetch SIDE DOC prints curl's time_total, status and size for DOC from decant or the baseline,
# fakeupstream, as bench-metadata.sh fetches it.
fetch() {
	local name=${2%%:*} variant=${2##*:} path=${2%%:*} repo=$REPO accept=$FULL auth=()
	case $variant in
	abbreviated) accept=$ABBREV ;;
	pypi) path=simple/$name/ repo=$PREPO accept=$PIP ;;
	esac
	local url=http://$UP/$path
	if [ "$1" = decant ]; then url=$GW/$repo/$path auth=(-H "Authorization: Bearer $(token ci-a)"); fi
	curl -s -o /dev/null ${auth[@]+"${auth[@]}"} -H "Accept: $accept" -w '%{time_total} %{http_code} %{size_download}\n' "$url"
}

# show_reads reads each distinct read of READS once and prints what it answers.
show_reads() {
	local r label who path seen="" body
	for r in "${READS[@]}"; do
		IFS='|' read -r label who path <<<"$r"
		case " $seen " in *" $who$path "*) continue ;; esac
		seen="$seen $who$path"
		body=$(curl -sS -b "$(matrix_jar "$who")" "$API$path")
		case $path in
		/audit*)
			echo "$label, $who $path: $(jq -c '{events: (.events | length), newest: .events[0].at, oldest: .events[-1].at,
				consumers: ([.events[] | "\(.consumer.id) \(.consumer.kind)"] | unique)}' <<<"$body")"
			check "$who's $path holds a full page of events" "$(jq '.events | length' <<<"$body")" 100
			case $path in *account=ci-a*) check "$who's $path holds only ci-a's events" "$(jq -c '[.events[].consumer.id] | unique' <<<"$body")" '["ci-a"]' ;; esac ;;
		/pulled*)
			echo "$label, $who $path: $(jq -c '{account, since, versions: (.versions | length), severities, skipped: (.skipped | length)}' <<<"$body")"
			check "$who's $path holds versions" "$(jq '.versions | length > 0' <<<"$body")" true ;;
		*)
			echo "$label, $who $path: $(jq -c 'with_entries(if .key == "days" or .key == "latest" then .value |= length else . end)' <<<"$body")" ;;
		esac
	done
}

metadata() {
	local doc name variant src dst round cond conds i sides side out secs code bytes events
	say "Metadata: decant's metadata latency with and without the UI read load, $ROUNDS rounds of $PAIRS alternating pairs per document"
	rm -rf "$E2E_DIR/upstream"
	mkdir -p "$E2E_DIR/upstream"
	: > "$E2E_DIR/input.tsv"
	for doc in $DOCS; do
		name=${doc%%:*} variant=${doc##*:}
		if [ "$variant" = pypi ]; then
			cp "data/pypi/simple/$name.json" "$(fakeupstream_file "simple/$name/" .pep691)"
			cp "data/pypi/pypi/$name.json" "$(fakeupstream_file "pypi/$name/json")"
			printf '%s\t%s\n' "$name/$variant" "$(cat "data/pypi/simple/$name.json" "data/pypi/pypi/$name.json" | wc -c | tr -d ' ')" >> "$E2E_DIR/input.tsv"
			continue
		fi
		src=data/npm/$variant/$name.json
		dst=$E2E_DIR/upstream/$name
		[ "$variant" = abbreviated ] && dst=$dst.abbreviated
		cp "$src" "$dst"
		printf '%s\t%s\n' "$name/$variant" "$(wc -c < "$src" | tr -d ' ')" >> "$E2E_DIR/input.tsv"
	done
	bin/fakeupstream -addr "$UP" -dir "$E2E_DIR/upstream" -log "$E2E_DIR/fakeupstream.log" 2> /dev/null &
	pids+=($!)
	fresh_copy
	local started
	started=$(now)
	E2E_PYPI=http://$UP/ scripts/slice-e2e/serve.sh -upstream "http://$UP" -osv "http://$MIRROR" -ttl 1h -providers "$PROVIDERS" > /dev/null
	echo "serve.sh returned after the first npm and PyPI sync, $(echo "$(now) - $started" | bc) s: $(db "select ecosystem || ' ' || count(*) from osv_advisory group by ecosystem" | paste -sd, -) advisories"
	discovered
	sign_in_people
	check "the four people and their roles" "$(for p in $PEOPLE; do curl -sS -b "$(matrix_jar "$p")" "$API/me" | jq -r '"\(.name)=\(.roles | join(","))"'; done | paste -sd' ' -)" \
		"dex1:dev000=developer dex1:dev001=developer dex1:dev002=developer dex1:dev003=security_analyst"
	show_reads
	for doc in $DOCS; do
		for side in decant baseline; do
			out=$(fetch "$side" "$doc")
			read -r secs code bytes <<<"$out"
			[ "$code" = 200 ] || { echo "warm-up: $side $doc answered $code" >&2; exit 1; }
		done
	done
	: > "$E2E_DIR/bench.tsv"
	for round in $(seq 1 "$ROUNDS"); do
		conds="quiet loaded"
		[ $((round % 2)) = 1 ] || conds="loaded quiet"
		for cond in $conds; do
			events=$(db "select count(*) from audit_event where kind = 'metadata_filtered'")
			[ "$cond" = quiet ] || ui_start
			echo "round $round $cond: load $(sysctl -n vm.loadavg | awk '{print $2}')"
			for doc in $DOCS; do
				for i in $(seq 1 $PAIRS); do
					sides="baseline decant"
					[ $((i % 2)) = 0 ] && sides="decant baseline"
					for side in $sides; do
						# Not read < <(...): bash 3.2 leaks a descriptor per process substitution.
						out=$(fetch "$side" "$doc")
						read -r secs code bytes <<<"$out"
						[ "$code" = 200 ] || { echo "round $round $cond: $side $doc answered $code" >&2; exit 1; }
						printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$cond" "$round" "${doc%%:*}/${doc##*:}" "$side" "$secs" "$bytes" >> "$E2E_DIR/bench.tsv"
					done
				done
			done
			if [ "$cond" = loaded ]; then
				unload
				ui_report "metadata round $round"
				echo "  UI load: $ui_line"
			fi
			echo "  $(($(db "select count(*) from audit_event where kind = 'metadata_filtered'") - events)) metadata_filtered events written"
		done
	done
	scripts/slice-e2e/serve.sh -stop

	say "Metadata: decant's p50 per round, median of the rounds with and without the UI read load, and their ratio"
	# For each condition, document and round: decant's p50 and the baseline's by nearest rank, and
	# the added p50, their difference. Then per document: the median over rounds of each.
	awk -F'\t' '
	function sortn(a, n,   i, j, t) { for (i = 2; i <= n; i++) { t = a[i]; for (j = i - 1; j >= 1 && a[j] > t; j--) a[j + 1] = a[j]; a[j + 1] = t } }
	function rank(a, n, p,   k) { sortn(a, n); k = int(p * n); if (k < p * n) k++; return a[k] }
	function median(a, n) { sortn(a, n); return n % 2 ? a[(n + 1) / 2] : (a[n / 2] + a[n / 2 + 1]) / 2 }
	FNR == NR { input[$1] = $2; next }
	{ k = $1 SUBSEP $3 SUBSEP $2 SUBSEP $4; n[k]++; v[k, n[k]] = $5 * 1000
	  if (!($3 in seen)) { seen[$3] = 1; order[++docs] = $3 }
	  if ($2 > rounds) rounds = $2 }
	END {
		printf "%-21s %10s %-6s %s\n", "document", "in bytes", "cond", "decant p50 ms per round; median; added p50 median"
		bad = 0
		for (d = 1; d <= docs; d++) {
			for (c = 0; c < 2; c++) {
				cond = c ? "loaded" : "quiet"; line = ""
				for (r = 1; r <= rounds; r++) {
					for (s = 0; s < 2; s++) {
						side = s ? "decant" : "baseline"; k = cond SUBSEP order[d] SUBSEP r SUBSEP side
						m = n[k]; for (i = 1; i <= m; i++) a[i] = v[k, i]
						p50[side] = rank(a, m, 0.5)
					}
					dec[r] = p50["decant"]; add[r] = p50["decant"] - p50["baseline"]
					line = line sprintf(" %.2f", dec[r])
				}
				med[c] = median(dec, rounds); madd[c] = median(add, rounds)
				printf "%-21s %10d %-6s%s; %.2f; %.2f\n", order[d], input[order[d]], cond, line, med[c], madd[c]
			}
			ratio = med[1] / med[0]
			verdict = ratio <= 1.5 ? "within" : "OVER"
			if (ratio > 1.5) bad++
			printf "%-21s ratio of the medians %.3f, %s 1.5 (added p50 %.2f against %.2f ms)\n", order[d], ratio, verdict, madd[1], madd[0]
		}
		exit (bad > 0)
	}' "$E2E_DIR/input.tsv" "$E2E_DIR/bench.tsv" || metadata_box=FAILS
	echo "metadata box: ${metadata_box:-passes}"
}

# run SIDE ROUND runs one cold npm ci on a new copy of the template, quiet or loaded, appends its
# row to rounds.tsv, and sets took and added.
run() {
	local side=$1 round=$2 logstart=1 status=0 load1 r0 started up pid poller before after start cpu0 cpu1
	rm -rf "$W" "$E2E_DIR/poll.jsonl" "$E2E_DIR/flood.json" "$E2E_DIR/ui.json"
	mkdir -p "$W/project"
	cp "$LOCK/package.json" "$LOCK/package-lock.json" "$W/project/"
	fresh_copy
	[ ! -f "$E2E_DIR/serve.log" ] || logstart=$(($(wc -l < "$E2E_DIR/serve.log") + 1))
	local deadline=$((SECONDS + 90))
	while :; do
		load1=$(sysctl -n vm.loadavg | awk '{print $2}')
		if awk -v load="$load1" -v gate="$LOAD_GATE" 'BEGIN {exit !(load < gate)}'; then break; fi
		if [ "$SECONDS" -ge "$deadline" ]; then
			echo "round $round $build $side: load $load1 still at or above $LOAD_GATE after 90 s" >&2
			exit 1
		fi
		sleep 5
	done
	echo "round $round $build $side: load $load1, top CPU processes"
	ps -Ao pcpu,comm -r | awk 'NR>1 && NR<=6 {sub(".*/", "", $2); print $1, $2}'
	r0=$(db "select coalesce(max(rowid), 0) from audit_event")
	started=$(now)
	"$checkout/scripts/slice-e2e/serve.sh" -nowait -osv "http://$MIRROR" -trusted 127.0.0.1/32 -providers "$PROVIDERS" > /dev/null
	up=$(echo "$(now) - $started" | bc)
	pid=$(cat "$E2E_DIR/decant.pid")
	(while :; do
		w=$(stat -f %z "$E2E_DIR/decant.db-wal" 2>/dev/null || echo 0)
		vars 2>/dev/null | jq -c --arg t "$(now)" --argjson w "$w" '{t: ($t | tonumber), wal: $w, depth: .audit.queue_depth, syncs: (.findings_osv_sync_cycles.npm // 0)}' || true
		sleep 0.05
	done >> "$E2E_DIR/poll.jsonl") &
	poller=$!
	pids+=("$poller")
	discovered
	api PUT /settings -d "$(api GET /settings | jq -c --arg r "$REPO" '.report_only = {($r): true}')" > /dev/null
	sign_in_people
	(umask 077 && printf 'registry=%s/%s/\nupdate-notifier=false\ncache=%s/cache\n//%s/%s/:_authToken=%s\n' \
		"$GW" "$REPO" "$W" "$E2E_GW" "$REPO" "$(token ci-a)" > "$W/npmrc")
	local began="" ui_on="" flood_on=""
	case $side in loaded | ui) ui_on=1 ;; esac
	case $side in loaded | flood) flood_on=1 ;; esac
	[ -z "$ui_on" ] || ui_start
	if [ -n "$flood_on" ]; then
		bin/startflood -url "$API/auth/dex1/start" -xff "$SRC" -c "$INFLIGHT" -out "$E2E_DIR/flood.json" &
		load_pids+=($!)
	fi
	if [ "$side" != quiet ]; then
		began=$(now)
		sleep 0.5
	fi
	before=$(vars | jq -c .audit.commit_wait)
	cpu0=$(ps -o cputime= -p "$pid")
	start=$(now)
	(cd "$W/project" && NPM_CONFIG_USERCONFIG="$W/npmrc" NPM_CONFIG_GLOBALCONFIG=/dev/null \
		npm ci --prefer-online --ignore-scripts --no-audit --no-fund) > "$E2E_DIR/npm-$side.out" 2>&1 || status=$?
	took=$(echo "$(now) - $start" | bc)
	after=$(vars | jq -c .audit.commit_wait)
	cpu1=$(ps -o cputime= -p "$pid")
	unload
	local ended
	ended=$(now)
	kill "$poller"
	wait "$poller" 2>/dev/null || true
	[ "$status" = 0 ] || { echo "npm ci ($side, round $round) exited $status:" >&2; tail -20 "$E2E_DIR/npm-$side.out" >&2; exit 1; }

	local b a whole gt100 gt250 depth wal loaded bulk_end cpu
	added=$(grep -oE 'added [0-9]+ packages' "$E2E_DIR/npm-$side.out" | grep -oE '[0-9]+' || echo 0)
	b=$(jq -c .buckets <<<"$before")
	a=$(jq -c .buckets <<<"$after")
	whole=$(pct "$b" "$a")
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
	cpu=$(perl -e 'sub secs { my $t = 0; $t = $t * 60 + $_ for split /:/, $_[0]; $t } printf "%.0f", 100 * (secs($ARGV[1]) - secs($ARGV[0])) / $ARGV[2]' "$cpu0" "$cpu1" "$took")

	tail -n "+$logstart" "$E2E_DIR/serve.log" | grep 'gateway request' > "$E2E_DIR/access.log" || true
	{ grep -E 'path=[^ ]*\.tgz ' "$E2E_DIR/access.log" || true; } | { grep -oE 'request_id=[0-9a-f]+' || true; } | cut -d= -f2 | sort > "$E2E_DIR/artifact-ids"
	db "select request_id from audit_event where rowid > $r0 and kind like 'artifact%'" | sort > "$E2E_DIR/audited-ids"
	local artifacts unaudited full limited
	artifacts=$(wc -l < "$E2E_DIR/artifact-ids" | tr -d ' ')
	unaudited=$(comm -23 "$E2E_DIR/artifact-ids" "$E2E_DIR/audited-ids" | wc -l | tr -d ' ')
	full=$(tail -n "+$logstart" "$E2E_DIR/serve.log" | grep -c 'queue full' || true)
	limited=$(grep -c 'status=429' "$E2E_DIR/access.log" || true)
	check "round $round $side: npm ci added packages" "$([ "$added" -gt 0 ] && echo yes || echo no)" yes
	check "round $round $side: no gateway response was a 429" "$limited" 0
	check "round $round $side: npm ci asked decant for each package's tarball" "$([ "$artifacts" -ge "$added" ] && echo yes || echo no)" yes
	check "round $round $side: every tarball request has an audit event" "$unaudited" 0
	# The counter counts only completed syncs, so a bulk load still running when npm ci ended must
	# still complete, which the script waits for after the timed install.
	if [ "$bulk_end" = never ]; then
		for _ in $(seq 1 600); do [ "$(vars | jq '.findings_osv_sync_cycles.npm // 0')" -ge 1 ] && break; sleep 0.5; done
		[ "$(vars | jq '.findings_osv_sync_cycles.npm // 0')" -ge 1 ] || bulk_end=failed
	fi
	check "round $round $side: the bulk load ended after npm ci began" \
		"$([ "$bulk_end" = never ] || { [ "$bulk_end" != failed ] && [ "$(echo "$bulk_end > 0" | bc)" = 1 ]; } && echo yes || echo no)" yes

	local flood=- ui=-
	if [ "$side" != quiet ]; then
		check "round $round $side: the load spans the install" \
			"$(perl -e 'print $ARGV[0] <= $ARGV[1] && $ARGV[2] >= $ARGV[1] + $ARGV[3] ? "yes" : "no"' "$began" "$start" "$ended" "$took")" yes
	fi
	if [ -n "$flood_on" ]; then
		local n302 sent
		n302=$(jq '.Status["302"].N // 0' "$E2E_DIR/flood.json")
		sent=$(jq .Sent "$E2E_DIR/flood.json")
		flood=$(jq -r '"\(.Sent) starts at \(.Rate | floor)/s, errors \(.Errors), " +
			([.Status | to_entries[] | "\(.key) x\(.value.N) (p50 \(.value.P50) ms)"] | join(", "))' "$E2E_DIR/flood.json")
		check "round $round $side: every start got 302 and none a transport error" "$n302 $(jq .Errors "$E2E_DIR/flood.json")" "$sent 0"
	fi
	if [ -n "$ui_on" ]; then
		ui_report "round $round $side"
		ui=$ui_line
	fi
	scripts/slice-e2e/serve.sh -stop
	printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$round" "$side" "$load1" "$up" "$took" "$added" \
		"$(echo "$whole" | tr '\t' '/')" "$gt100" "$gt250" "$depth" "$wal" "$artifacts" "$unaudited" "$full" "$bulk_end" "$cpu" "$flood" "$ui" >> "$results"
	echo "round $round $side: startup ${up}s, npm ci ${took}s, $added added; commit wait n/p50/p95/p99 $(echo "$whole" | tr '\t' '/') ms, over 100 ms $gt100, over 250 ms $gt250; queue depth $depth, WAL ${wal} MB; $artifacts tarballs, $unaudited unaudited, $full queue full; bulk load ended ${bulk_end}s in; decant ${cpu}% of a core; load $load1"
	[ -z "$flood_on" ] || echo "  flood: $flood"
	[ -z "$ui_on" ] || echo "  UI: $ui"
}

pair() {
	local round=$1 i side ratio took_quiet added_quiet t a
	local sides
	read -r -a sides <<<"$SIDES"
	local n=${#sides[@]}
	for i in $(seq 0 $((n - 1))); do
		side=${sides[$(((i + round - 1) % n))]}
		run "$side" "$round"
		printf -v "took_$side" '%s' "$took"
		printf -v "added_$side" '%s' "$added"
	done
	for side in "${sides[@]}"; do
		[ "$side" != quiet ] || continue
		t=took_$side a=added_$side
		check "round $round: $side added the packages that quiet did" "${!a}" "$added_quiet"
		ratio=$(perl -e 'printf "%.3f", $ARGV[0] / $ARGV[1]' "${!t}" "$took_quiet")
		echo "round $round: quiet ${took_quiet}s, $side ${!t}s, ratio $ratio"
		printf 'ratio\t%s\t%s\t%s\n' "$round" "$ratio" "$side" >> "$results"
	done
}

rounds() {
	local round side ratio build checkout template results
	local builds=(head)
	if [ -n "$BASELINE_DIR" ]; then builds=(baseline head); fi
	for build in "${builds[@]}"; do
		results=$E2E_DIR/$build.tsv
		printf 'round\tside\tload1\tstartup_s\tnpm_s\tadded\tcommit_wait_n/p50/p95/p99\tover100\tover250\tmax_depth\tmax_wal_mb\ttarballs\tunaudited\tqueue_full\tbulk_end_s\tcpu_pct\tflood\tui\n' > "$results"
	done
	for round in $(seq 1 "$ROUNDS"); do
		for build in "${builds[@]}"; do
			results=$E2E_DIR/$build.tsv
			if [ "$build" = baseline ]; then
				checkout=$BASELINE_DIR
				template=$E2E_DIR/baseline.db
			else
				checkout=$PWD
				template=$E2E_DIR/template.db
			fi
			pair "$round"
		done
		if [ -n "$BASELINE_DIR" ]; then builds=("${builds[1]}" "${builds[0]}"); fi
	done
	mv "$E2E_DIR/head.tsv" "$E2E_DIR/rounds.tsv"
	results=$E2E_DIR/rounds.tsv
	local sides
	read -r -a sides <<<"$SIDES"
	# median prints the median of the numbers on stdin.
	median() { sort -n | awk '{a[NR] = $1} END {print NR % 2 ? a[(NR + 1) / 2] : (a[NR / 2] + a[NR / 2 + 1]) / 2}'; }
	local waits p95 p99 over wal cpu penalty worst
	for side in "${sides[@]}"; do
		waits=$(awk -F'\t' -v s="$side" '$2 == s {print $7}' "$results")
		# A percentile past the last bucket, such as >2500, counts as its lower bound, which is
		# over the budget.
		p95=$(cut -d/ -f3 <<<"$waits" | tr -d '>' | median)
		p99=$(cut -d/ -f4 <<<"$waits" | tr -d '>' | median)
		over=$(cut -d/ -f3,4 <<<"$waits" | tr -d '>' | awk -F/ '$1 >= 100 || $2 >= 250' | wc -l | tr -d ' ')
		wal=$(awk -F'\t' -v s="$side" '$2 == s {print $11}' "$results")
		cpu=$(awk -F'\t' -v s="$side" '$2 == s {print $16}' "$results")
		say "$side: commit wait p95 per round $(cut -d/ -f3 <<<"$waits" | paste -sd' ' -), median $p95 ms; p99 per round $(cut -d/ -f4 <<<"$waits" | paste -sd' ' -), median $p99 ms; $over of $ROUNDS runs over budget; waits over 100 ms per round $(awk -F'\t' -v s="$side" '$2 == s {print $8}' "$results" | paste -sd' ' -) and over 250 ms $(awk -F'\t' -v s="$side" '$2 == s {print $9}' "$results" | paste -sd' ' -), of $(awk -F'\t' -v s="$side" '$2 == s {split($7, w, "/"); print w[1]; exit}' "$results") each; largest WAL per round $(paste -sd' ' - <<<"$wal") MB, median $(median <<<"$wal"); decant's CPU per round $(paste -sd' ' - <<<"$cpu")% of a core"
		[ "$side" != quiet ] || continue
		ratio=$(awk -F'\t' -v s="$side" '$1 == "ratio" && $4 == s {print $3}' "$results" | median)
		penalty=$(awk -F'\t' -v s="$side" '$2 == "quiet" || $2 == s {
			split($7, w, "/"); sub(/^>/, "", w[3]); p[$1] += ($2 == s ? w[3] : -w[3])
		} END {for (r in p) print p[r]}' "$results" | median)
		worst=$(cut -d/ -f4 <<<"$waits" | tr -d '>' | sort -n | tail -1)
		echo "$side median paired p95 increase ${penalty} ms, worst p99 ${worst} ms"
		box=$(perl -e 'print $ARGV[0] < 100 && $ARGV[1] < 250 && $ARGV[2] <= 1.5 && $ARGV[3] <= 30 ? "passes" : "FAILS"' "$p95" "$worst" "$ratio" "$penalty")
		echo "$side installs over their round's quiet install: $(awk -F'\t' -v s="$side" '$1 == "ratio" && $4 == s {print $3}' "$results" | paste -sd' ' -), median $ratio; $([ "$side" = loaded ] && echo "the box $box" || echo "$box by the box's rule, which judges only loaded")"
		[ "$side" != loaded ] || rounds_box=$box
	done
}

for phase in $PHASES; do
	case $phase in
	metadata) metadata ;;
	rounds) rounds ;;
	*) echo "unknown phase $phase" >&2; exit 2 ;;
	esac
done
say "Result: $fails failed checks; metadata box ${metadata_box:-passes}; rounds box ${rounds_box:-not run}"
[ "$fails" = 0 ] && [ "${metadata_box:-passes}" = passes ] && [ "${rounds_box:-passes}" = passes ]
