#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# shellcheck disable=SC2153 # lib.sh, which shellcheck reads only with -x, sets REPO.
# bench-metadata.sh measures the time decant adds to a packument or a PyPI project page: the
# perf boxes of P10 and P18.
#
#	scripts/slice-e2e/bench-metadata.sh [rounds]     (default 5)
#
# The baseline is fakeupstream serving the raw bytes from disk. decant serve sits in front of
# the same fakeupstream with a warm cache, so the difference is decant's own work: identify,
# read the cached copy, Index, Decide, Render, audit and hash. Each round sends 20 alternating
# curl requests to each side for each document, under two conditions:
#
#   none      no advisories and no rules. The bench database is a copy of E2E_OSV_DB with the
#             three npm packages' own advisories deleted (BENCH_OSV_DB, default
#             data/osv/live.db), and osvseed's PyPI export is empty. No metadata_filtered event
#             may be written, or the run fails.
#   ranges50  the 50 ranges of internal/vercmp/testdata/renovate-ranges.json seeded for each
#             npm package as MODERATE advisories through an OSV poll of scripts/slice-e2e/osvseed.
#             Under the default thresholds they warn, so covered versions carry "deprecated".
#             The PyPI projects still have no advisories.
#
# npm documents come from data/npm/{full,abbreviated}/<name>.json, which
# go run ./scripts/record-npm-fixtures [-abbreviated] -out data/npm/<variant> <name> records.
# A PyPI project is two documents, data/pypi/simple/<name>.json and data/pypi/pypi/<name>.json,
# which go run ./scripts/record-pypi-fixtures -out data/pypi <name> records. Its baseline is the
# Simple page alone, as pip would fetch it, and decant reads both documents from its cache.
# Raw times go to $E2E_DIR/bench.tsv and the summary to stdout. The summary also gives the added
# p50 per MB of input, both documents for a PyPI project, and each document's ratio to renovate
# full in the same condition.
#
# BENCH_EXCEPTIONS=N (default 0) is P52's perf box: before the rounds, N approved exceptions are
# written through policy by scripts/slice-e2e/seedexceptions, each for a different person and one
# version of one of the three npm packages in turn, so each npm request carries about N/3 rules
# whose scope does not match ci-a. decant restarts to load them, and the run stops unless the
# running decant lists all N and explain answers bench-0000's version by its exception's rule. The
# exceptions stay for both conditions.
E2E_DIR=${E2E_DIR:-data/slice-e2e-bench}
E2E_GW=${E2E_GW:-127.0.0.1:18280}
E2E_API=${E2E_API:-127.0.0.1:18281}
E2E_DEBUG=${E2E_DEBUG:-127.0.0.1:18282}
E2E_OSV_DB=$E2E_DIR/osv-base.db
UP=127.0.0.1:18290
SEED=127.0.0.1:18299
E2E_PYPI=http://$UP/
export E2E_DIR E2E_GW E2E_API E2E_DEBUG E2E_OSV_DB E2E_PYPI
# shellcheck source=scripts/slice-e2e/lib.sh disable=SC1091
source "$(dirname "$0")/lib.sh"
ROUNDS=${1:-5}
PAIRS=20
FULL=application/json
ABBREV=application/vnd.npm.install-v1+json
PIP="application/vnd.pypi.simple.v1+json, application/vnd.pypi.simple.v1+html; q=0.1, text/html; q=0.01"
DOCS="renovate:full renovate:abbreviated react:abbreviated is-number:full botocore:pypi numpy:pypi six:pypi"
PACKAGES="renovate react is-number"

pids=()
cleanup() {
	scripts/slice-e2e/serve.sh -stop
	for p in ${pids[@]+"${pids[@]}"}; do kill "$p" 2>/dev/null || true; done
}
trap cleanup EXIT
trap 'exit 130' INT TERM

mkdir -p "$E2E_DIR/upstream"
: > "$E2E_DIR/input.tsv"
fakeupstream_file() { printf '%s/%s%s' "$E2E_DIR/upstream" "${1//\//%2F}" "${2:-}"; }
for doc in $DOCS; do
	name=${doc%%:*} variant=${doc##*:}
	if [ "$variant" = pypi ]; then
		for src in "data/pypi/simple/$name.json" "data/pypi/pypi/$name.json"; do
			[ -f "$src" ] || { echo "missing $src: go run ./scripts/record-pypi-fixtures -out data/pypi $name" >&2; exit 1; }
		done
		cp "data/pypi/simple/$name.json" "$(fakeupstream_file "simple/$name/" .pep691)"
		cp "data/pypi/pypi/$name.json" "$(fakeupstream_file "pypi/$name/json")"
		printf '%s\t%s\n' "$name/$variant" "$(cat "data/pypi/simple/$name.json" "data/pypi/pypi/$name.json" | wc -c)" >> "$E2E_DIR/input.tsv"
		continue
	fi
	src=data/npm/$variant/$name.json
	[ -f "$src" ] || { echo "missing $src: go run ./scripts/record-npm-fixtures $( [ "$variant" = abbreviated ] && echo '-abbreviated ')-out data/npm/$variant $name" >&2; exit 1; }
	dst=$E2E_DIR/upstream/$name
	[ "$variant" = abbreviated ] && dst=$dst.abbreviated
	cp "$src" "$dst"
	printf '%s\t%s\n' "$name/$variant" "$(wc -c < "$src")" >> "$E2E_DIR/input.tsv"
done
cp "${BENCH_OSV_DB:-data/osv/live.db}" "$E2E_OSV_DB"
# shellcheck disable=SC2086
in=$(printf "'%s'," $PACKAGES)
sqlite3 "$E2E_OSV_DB" "DELETE FROM osv_affected WHERE ecosystem = 'npm' AND package IN (${in%,})"

go build -o bin/fakeupstream ./cmd/fakeupstream
go build -o bin/osvseed ./scripts/slice-e2e/osvseed
go build -o bin/seedexceptions ./scripts/slice-e2e/seedexceptions
./bin/fakeupstream -addr "$UP" -dir "$E2E_DIR/upstream" -log "$E2E_DIR/fakeupstream.log" 2> /dev/null &
pids+=($!)

seed() {
	[ -n "${seeder:-}" ] && { kill "$seeder"; wait "$seeder" 2>/dev/null || true; }
	./bin/osvseed -addr "$SEED" "$@" &
	seeder=$!
	pids+=("$seeder")
	sleep 1
}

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

measure() {
	local cond=$1
	for doc in $DOCS; do
		fetch decant "$doc" > /dev/null
		fetch baseline "$doc" > /dev/null
	done
	local events
	events=$(db "select count(*) from audit_event where kind = 'metadata_filtered'")
	for round in $(seq 1 "$ROUNDS"); do
		echo "$cond round $round: load $(uptime | sed 's/.*load averages*: //')"
		for doc in $DOCS; do
			for i in $(seq 1 $PAIRS); do
				sides="baseline decant"
				[ $((i % 2)) = 0 ] && sides="decant baseline"
				for side in $sides; do
					# Not read < <(...): bash 3.2 leaks a descriptor per process substitution.
					out=$(fetch "$side" "$doc")
					read -r secs code bytes <<< "$out"
					[ "$code" = 200 ] || { echo "$side $doc answered $code" >&2; exit 1; }
					printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$cond" "$round" "${doc%%:*}/${doc##*:}" "$side" "$secs" "$bytes" >> "$E2E_DIR/bench.tsv"
				done
			done
		done
	done
	events=$(($(db "select count(*) from audit_event where kind = 'metadata_filtered'") - events))
	echo "$cond: $events metadata_filtered events written during the rounds"
	[ "$cond" != none ] || [ "$events" = 0 ] || { echo "none wrote metadata_filtered events, so decant withheld or passed something through" >&2; exit 1; }
	vars | jq -c '{gateway, store, upstream_fetches}'
}

# exceptions seeds BENCH_EXCEPTIONS approved exceptions on a stopped decant, restarts it, and
# checks that the running decant holds them.
exceptions() {
	local rules got
	[ "${BENCH_EXCEPTIONS:-0}" -gt 0 ] || return 0
	scripts/slice-e2e/serve.sh -stop
	# shellcheck disable=SC2086
	./bin/seedexceptions -db "$E2E_DIR/decant.db" -repo "$REPO" -n "$BENCH_EXCEPTIONS" $PACKAGES
	scripts/slice-e2e/serve.sh -upstream "http://$UP" -osv "http://$SEED" -ttl 1h
	rules=$(api GET /rules | jq '[.rules[] | select(.origin | startswith("exception:"))] | length')
	api POST /users -d '{"name":"bench-0000"}' > /dev/null
	got=$(api GET "/explain?account=bench-0000&package=${PACKAGES%% *}&version=0.0.0&repository=$REPO" | jq -r '.decisions[0] | "\(.effect) \(.reason)"')
	echo "exceptions: decant lists $rules exception rules; ${PACKAGES%% *} 0.0.0 for bench-0000 is $got"
	[ "$rules" = "$BENCH_EXCEPTIONS" ] && [ "$got" = "allow rule_allow" ] || { echo "decant does not hold the seeded exceptions" >&2; exit 1; }
}

advisories() {
	for p in $PACKAGES; do
		echo "$1: $p has $(db "select count(*) from osv_affected where ecosystem = 'npm' and package = '$p'") advisories"
	done
	echo "$1: PyPI has $(db "select count(*) from osv_affected where ecosystem = 'pypi'") advisories"
}

: > "$E2E_DIR/bench.tsv"
echo "bench-metadata: $ROUNDS rounds of $PAIRS alternating pairs per document, $(sysctl -n machdep.cpu.brand_string 2>/dev/null || uname -m)"
seed
scripts/slice-e2e/serve.sh -fresh -upstream "http://$UP" -osv "http://$SEED" -ttl 1h
exceptions
advisories none
measure none

scripts/slice-e2e/serve.sh -stop
# shellcheck disable=SC2086
seed $PACKAGES
scripts/slice-e2e/serve.sh -upstream "http://$UP" -osv "http://$SEED" -ttl 1h
advisories ranges50
measure ranges50

# For each condition, document and round: p50 and p95 by nearest rank of each side, and the
# difference. Then per condition and document: the median over rounds and the range.
awk -F'\t' '
function rank(arr, n, p,   i, j, t, k) {
	for (i = 2; i <= n; i++) { t = arr[i]; for (j = i - 1; j >= 1 && arr[j] > t; j--) arr[j + 1] = arr[j]; arr[j + 1] = t }
	k = int(p * n); if (k < p * n) k++; return arr[k]
}
function median(arr, n,   i, j, t) {
	for (i = 2; i <= n; i++) { t = arr[i]; for (j = i - 1; j >= 1 && arr[j] > t; j--) arr[j + 1] = arr[j]; arr[j + 1] = t }
	return n % 2 ? arr[(n + 1) / 2] : (arr[n / 2] + arr[n / 2 + 1]) / 2
}
FNR == NR { input[$1] = $2; next }
{ k = $1 SUBSEP $3 SUBSEP $2 SUBSEP $4; n[k]++; v[k, n[k]] = $5 * 1000; size[$1 SUBSEP $3 SUBSEP $4] = $6
  if (!(($1 SUBSEP $3) in seen)) { seen[$1 SUBSEP $3] = 1; order[++docs] = $1 SUBSEP $3 }
  if ($2 > rounds) rounds = $2 }
END {
	printf "%-9s %-21s %10s %10s %10s %11s %15s %13s %17s %9s %7s\n", "condition", "document", "in bytes", "raw bytes", "out bytes", "base p50 ms", "added p50 ms", "range", "added p95 ms", "ms/MB in", "ratio"
	for (d = 1; d <= docs; d++) {
		split(order[d], cd, SUBSEP)
		for (r = 1; r <= rounds; r++) {
			for (s = 0; s < 2; s++) {
				side = s ? "decant" : "baseline"; k = cd[1] SUBSEP cd[2] SUBSEP r SUBSEP side
				m = n[k]; for (i = 1; i <= m; i++) a[i] = v[k, i]
				p50[side] = rank(a, m, 0.5); for (i = 1; i <= m; i++) a[i] = v[k, i]; p95[side] = rank(a, m, 0.95)
			}
			add50[r] = p50["decant"] - p50["baseline"]; add95[r] = p95["decant"] - p95["baseline"]; base50[r] = p50["baseline"]
			lo50 = (r == 1 || add50[r] < lo50) ? add50[r] : lo50; hi50 = (r == 1 || add50[r] > hi50) ? add50[r] : hi50
			lo95 = (r == 1 || add95[r] < lo95) ? add95[r] : lo95; hi95 = (r == 1 || add95[r] > hi95) ? add95[r] : hi95
		}
		permb[d] = median(add50, rounds) / (input[cd[2]] / 1e6)
		if (cd[2] == "renovate/full") ref[cd[1]] = permb[d]
		line[d] = sprintf("%-9s %-21s %10d %10d %10d %11.2f %15.2f %6.2f-%6.2f %8.2f (%.2f-%.2f)", cd[1], cd[2], input[cd[2]], size[cd[1], cd[2], "baseline"],
			size[cd[1], cd[2], "decant"], median(base50, rounds), median(add50, rounds), lo50, hi50, median(add95, rounds), lo95, hi95)
	}
	for (d = 1; d <= docs; d++) {
		split(order[d], cd, SUBSEP)
		printf "%s %9.2f %7.2f\n", line[d], permb[d], permb[d] / ref[cd[1]]
	}
}' "$E2E_DIR/input.tsv" "$E2E_DIR/bench.tsv"
