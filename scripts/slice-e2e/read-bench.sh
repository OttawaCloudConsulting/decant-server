#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# read-bench.sh times the management API's read routes on a copy of a large audit table, signed
# in as a person: P51's perf box, which P53 to P55 extend with their routes.
#
#	scripts/slice-e2e/read-bench.sh TEMPLATE [rounds]     (default 5)
#
# TEMPLATE is a database with the 1x audit table, as audit-ci.sh template writes it. A copy that
# audit-ci.sh migrate has migrated starts at once, and any other waits for the migrations. The
# script copies TEMPLATE with cp, never cp -c, runs sync, and starts this checkout's decant serve
# on the copy with osv-mirror serving data/osv-mirror (E2E_MIRROR, default 127.0.0.1:19084) as
# its OSV source. serve.sh waits for the first npm sync, which fills the copy's empty osv_ tables
# from the mirror, so P53's views decide over real findings. The next poll is an hour away, so no
# sync runs while the script reads. The mirror needs go run ./scripts/osv-mirror build.
# dex.sh runs one Dex container, dex1, whose users dev000 to dev019 decant's provider dex1 signs
# in as dex1:dev000 to dex1:dev019, the template's people, each in the group devs with the role
# developer. So dex1:dev000's own page reads only events of consumer kind 2, as any Developer's
# does. Every one of them signs in once, and e2e-admin makes the template's service accounts
# that serve.sh does not, so that every consumer of the template has an account and a dry-run
# decides all of their traffic. reader is a local Security analyst, who reads any account's pages
# and runs the dry-run, and watcher a local Viewer, who reads the dashboards.
#
# PAGES holds each page: a label, the person whose session reads it, the path, its ceiling in
# milliseconds, the file that it posts, or nothing for a GET, and how many timed requests a round
# sends, or nothing for REQUESTS. Every audit window ends at the
# latest event of ci-a in the copy, not at the time of the run, and ci-a's deep page starts from
# the cursor that five pages of 1,000 end at. P53's pages are the person's pulled view, the last
# 30 days before the run, and the check of ci-load's 2,494-entry package-lock.json for that
# person. P54's pages are the four dashboards, each over the 30 UTC days that end with the day of
# the run, read by watcher. P55's page is the dry-run of an unscoped block rule, semver's every
# version blocked for everyone, which reader posts once a round. Before the rounds the script
# prints what each page answers: for a view, its versions by data state and severity, for a
# dashboard, its numbers with each list as its length, and for the dry-run its coverage, counts
# and skipped entries, which must account for every consumer-package that sqlite3 counts in
# audit_pulled in its window. A round sends one warm-up request of each page, then REQUESTS
# (default 20) requests of each, or the page's own count, the pages alternating, and records
# curl's time_total, and a dry-run's complete and coverage. Every request must answer 200. Each
# time goes to $E2E_DIR/reads.tsv. The summary prints each round's median per page and the
# 1-minute load, then each page's median of the round medians with its range. A page whose median
# is above its ceiling fails the run: CEILING_MS (default 50) for P51's audit pages, and
# VIEW_CEILING_MS (default 1000) for P53's and P54's. The dry-run's ceiling is its 10-second
# deadline, so it fails the run when 3 or more of its rounds answer complete false, and the
# summary lists each round's time and coverage. The copy is deleted on exit.
E2E_DIR=${E2E_DIR:-data/slice-e2e-read-bench}
E2E_GW=${E2E_GW:-127.0.0.1:19080}
E2E_API=${E2E_API:-127.0.0.1:19081}
E2E_DEBUG=${E2E_DEBUG:-127.0.0.1:19082}
export E2E_DIR E2E_GW E2E_API E2E_DEBUG
# shellcheck source=scripts/slice-e2e/dex.sh disable=SC1091
source "$(dirname "$0")/dex.sh"
# shellcheck source=scripts/slice-e2e/role-matrix.sh disable=SC1091
source scripts/slice-e2e/role-matrix.sh
TEMPLATE=${1:?usage: read-bench.sh TEMPLATE [rounds]}
ROUNDS=${2:-5}
REQUESTS=${REQUESTS:-20}
CEILING_MS=${CEILING_MS:-50}
VIEW_CEILING_MS=${VIEW_CEILING_MS:-1000}
MIRROR=${E2E_MIRROR:-127.0.0.1:19084}
DEX1=${E2E_DEX1_PORT:-5581}
PERSON=dex1:dev000
fails=0

[ -f data/osv-mirror/npm/all.zip ] || { echo "missing data/osv-mirror/npm: go run ./scripts/osv-mirror build" >&2; exit 1; }
mirror=""
cleanup() {
	scripts/slice-e2e/serve.sh -stop
	[ -z "$mirror" ] || kill "$mirror" 2>/dev/null || true
	dex_stop_all
	rm -f "$E2E_DIR/decant.db" "$E2E_DIR/decant.db-wal" "$E2E_DIR/decant.db-shm"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

rm -f "$E2E_DIR"/decant.db* "$E2E_DIR"/token-* "$E2E_DIR"/admin-* "$E2E_DIR"/jar-*
start=$(now)
cp "$TEMPLATE" "$E2E_DIR/decant.db"
sync
echo "copied $TEMPLATE ($(stat -f %z "$TEMPLATE") bytes) with cp and sync in $(echo "$(now) - $start" | bc) s"
devs=()
for i in $(seq 0 19); do devs+=("$(printf 'dev%03d:devs' "$i")"); done
dex_start dex1 "$DEX1" "$API/auth/dex1/callback" "${devs[@]}"
go build -o bin/osv-mirror ./scripts/osv-mirror
bin/osv-mirror serve -dir data/osv-mirror -addr "$MIRROR" > "$E2E_DIR/osv-mirror.log" 2>&1 &
mirror=$!
for _ in $(seq 1 50); do curl -s -o /dev/null "http://$MIRROR/" && break; sleep 0.1; done
start=$(now)
scripts/slice-e2e/serve.sh -osv "http://$MIRROR" -providers "[$(dex_provider dex1 '{"default_role":"developer"}')]"
echo "serve.sh returned after the first npm sync, $(echo "$(now) - $start" | bc) s: $(db "select count(*) from osv_advisory where ecosystem = 'npm'") npm advisories"
for _ in $(seq 1 100); do [ "$(vars | jq .identity.provider_unavailable)" = 0 ] && break; sleep 0.1; done
check "$PERSON signs in through dex1" "$(matrix_sign_in "$PERSON")" 200
check "$PERSON is a Developer" "$(curl -s -b "$(matrix_jar "$PERSON")" "$API/me" | jq -c '[.name, .roles]')" "[\"$PERSON\",[\"developer\"]]"
for i in $(seq 1 19); do
	matrix_sign_in "dex1:dev$(printf %03d "$i")" > /dev/null
done
for a in ci-api ci-data ci-dotnet ci-java ci-web; do
	api POST /service-accounts -d "{\"name\":\"$a\"}" > /dev/null
done
check "every consumer of the template has an account" "$(db "select count(*) from identity_account where id in
	(select distinct consumer_id from audit_pulled where consumer_kind <> 3)") of $(db "select count(distinct consumer_id) from audit_pulled where consumer_kind <> 3")" "27 of 27"
matrix_person reader security_analyst
check "reader signs in, a local Security analyst" "$(matrix_sign_in reader)" 200
matrix_person watcher viewer
check "watcher signs in, a local Viewer" "$(matrix_sign_in watcher)" 200

# The windows are the 7 days before the latest event of ci-a, which the consumer index finds.
end=$(db "select max(at) from audit_event where consumer_id = 'ci-a'")
rfc3339() { printf '%s.%09dZ' "$(date -u -r $(($1 / 1000000000)) +%Y-%m-%dT%H:%M:%S)" $(($1 % 1000000000)); }
since=$(rfc3339 $((end - 7 * 86400 * 1000000000)))
until=$(rfc3339 $((end + 1)))
week="since=$since&until=$until"
echo "window: $week"
cursor=""
for _ in 1 2 3 4 5; do
	cursor=$(curl -sSf -b "$(matrix_jar reader)" "$API/audit?account=ci-a&$week&limit=1000${cursor:+&cursor=$cursor}" | jq -r .next)
done

LOCK=scripts/slice-e2e/lockfiles/ci-load/package-lock.json
DRY_RUN=$E2E_DIR/dry-run-unscoped.json
echo '{"add":{"target":{"ecosystem":"npm","name":{"kind":"exact","value":"semver"},"versions":{"all":true}},"scope":{"kind":"everyone"},"action":"block"}}' > "$DRY_RUN"
PAGES=(
	"own-first-7d|$PERSON|/audit?$week|$CEILING_MS|"
	"ci-a-5000-deep|reader|/audit?account=ci-a&$week&cursor=$cursor|$CEILING_MS|"
	"semver-last-100|reader|/audit?ecosystem=npm&package=semver|$CEILING_MS|"
	"own-pulled-30d|$PERSON|/pulled|$VIEW_CEILING_MS|"
	"check-ci-load|$PERSON|/check?format=package-lock&repository=$REPO|$VIEW_CEILING_MS|$LOCK"
	"dash-blocks|watcher|/dashboards/blocks|$VIEW_CEILING_MS|"
	"dash-fail-open|watcher|/dashboards/fail-open|$VIEW_CEILING_MS|"
	"dash-impact|watcher|/dashboards/impact|$VIEW_CEILING_MS|"
	"dash-exceptions|watcher|/dashboards/exceptions|$VIEW_CEILING_MS|"
	"dry-run-unscoped|reader|/rules/dry-run|10000|$DRY_RUN|1"
)
# get PERSON PATH [FILE] prints the status and curl's time_total in milliseconds, and for a
# dry-run its complete and its coverage as decided/total. With FILE, it posts the file.
get() {
	curl -s -o "$E2E_DIR/body" -w '%{http_code} %{time_total}\n' -b "$(matrix_jar "$1")" ${3:+--data-binary "@$3"} "$API$2" |
		awk '{printf "%s %.3f", $1, $2 * 1000}'
	case $2 in /rules/dry-run) jq -j '" \(.complete) \(.coverage.decided)/\(.coverage.total)"' "$E2E_DIR/body" 2>/dev/null || true ;; esac
	echo
}
for p in "${PAGES[@]}"; do
	IFS='|' read -r label who path ceiling body n <<<"$p"
	echo "$label: $who ${body:+POST $body to }$path, ceiling $ceiling ms"
	case $path in
	/audit*)
		echo "  $(curl -sS -b "$(matrix_jar "$who")" "$API$path&count=true" |
			jq -c '{events: (.events | length), newest: .events[0].at, oldest: .events[-1].at, count, consumers: ([.events[] | "\(.consumer.id) \(.consumer.kind)"] | unique)}')" ;;
	/dashboards/*)
		echo "  $(curl -sS -b "$(matrix_jar "$who")" "$API$path" |
			jq -c 'with_entries(if .key == "days" or .key == "latest" then .value |= length else . end)')" ;;
	/rules/dry-run)
		curl -sS -b "$(matrix_jar "$who")" --data-binary "@$body" "$API$path" > "$E2E_DIR/dry-run-answer.json"
		echo "  $(jq -c '{add: .add.id, generation, since, complete, coverage, versions, changed, changes: (.changes | length), skipped}' "$E2E_DIR/dry-run-answer.json")"
		since=$(jq -r .since "$E2E_DIR/dry-run-answer.json")
		frac=${since#*.}
		frac=${frac%Z}
		[ "$frac" != "$since" ] || frac=0
		lo=$(($(date -j -u -f "%Y-%m-%dT%H:%M:%S" "${since%%.*}" +%s) * 1000000000 + 10#$(printf '%-9s' "$frac" | tr ' ' 0)))
		held=$(db "select count(*) from (select distinct consumer_kind, consumer_id, credential_id, repo, ecosystem, package
			from audit_pulled where last_served_at >= $lo or last_refused_at >= $lo)")
		check "$label: total and skipped account for sqlite3's $held consumer-packages of its window" \
			"$(jq '.coverage.total + ([.skipped[].reason | capture("not decided: (?<n>[0-9]+)$").n | tonumber] | add // 0)' "$E2E_DIR/dry-run-answer.json")" "$held" ;;
	*)
		echo "  $(curl -sS -b "$(matrix_jar "$who")" ${body:+--data-binary "@$body"} "$API$path" |
			jq -c '{account, versions: (.versions | length), entries: ([.versions[].entries // [] | length] | add),
				packages: ([.versions[] | "\(.repository) \(.package.name)"] | unique | length),
				data: (.versions | group_by(.decision.data) | map({(.[0].decision.data): length}) | add),
				severities, skipped: (.skipped | length)}')" ;;
	esac
done

printf 'round\tload1\tpage\ti\tstatus\tms\tcomplete\tcoverage\n' > "$E2E_DIR/reads.tsv"
for r in $(seq 1 "$ROUNDS"); do
	load=$(sysctl -n vm.loadavg | awk '{print $2}')
	for p in "${PAGES[@]}"; do
		IFS='|' read -r label who path ceiling body n <<<"$p"
		get "$who" "$path" "$body" > /dev/null
	done
	for i in $(seq 1 "$REQUESTS"); do
		for p in "${PAGES[@]}"; do
			IFS='|' read -r label who path ceiling body n <<<"$p"
			[ "$i" -le "${n:-$REQUESTS}" ] || continue
			read -r code ms complete coverage <<<"$(get "$who" "$path" "$body")"
			printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$r" "$load" "$label" "$i" "$code" "$ms" "$complete" "$coverage" >> "$E2E_DIR/reads.tsv"
		done
	done
done

say "Rounds: median ms of $REQUESTS requests per page, or of the page's own count"
check "every request answered 200" "$(awk -F'\t' 'NR > 1 && $5 != 200' "$E2E_DIR/reads.tsv" | wc -l | tr -d ' ')" 0
labels=()
for p in "${PAGES[@]}"; do labels+=("${p%%|*}"); done
printf 'round\tload1\t%s\n' "$(IFS=$'\t'; echo "${labels[*]}")"
median() { sort -n | awk '{v[NR] = $1} END {printf "%.3f", NR % 2 ? v[(NR + 1) / 2] : (v[NR / 2] + v[NR / 2 + 1]) / 2}'; }
for r in $(seq 1 "$ROUNDS"); do
	row="$r\t$(awk -F'\t' -v r="$r" '$1 == r {print $2; exit}' "$E2E_DIR/reads.tsv")"
	for l in "${labels[@]}"; do
		row+="\t$(awk -F'\t' -v r="$r" -v l="$l" '$1 == r && $3 == l {print $6}' "$E2E_DIR/reads.tsv" | median)"
	done
	printf '%b\n' "$row"
done | tee "$E2E_DIR/rounds.tsv"
say "Pages: median of the $ROUNDS round medians, range, and each page's ceiling"
for p in "${PAGES[@]}"; do
	IFS='|' read -r l who path ceiling body n <<<"$p"
	col=$(($(printf '%s\n' "${labels[@]}" | grep -nx "$l" | cut -d: -f1) + 2))
	m=$(cut -f"$col" "$E2E_DIR/rounds.tsv" | median)
	range=$(cut -f"$col" "$E2E_DIR/rounds.tsv" | sort -n | sed -n '1p;$p' | paste -sd' ' - | sed 's/ / to /')
	case $path in
	/rules/dry-run)
		echo "$l, each round's time, complete and coverage:"
		awk -F'\t' -v l="$l" '$3 == l {printf "  round %s: %s ms, complete %s, %s consumer-packages\n", $1, $6, $7, $8}' "$E2E_DIR/reads.tsv"
		incomplete=$(awk -F'\t' -v l="$l" '$3 == l && $7 != "true"' "$E2E_DIR/reads.tsv" | wc -l | tr -d ' ')
		check "$l: median $m ms ($range), $incomplete of $ROUNDS rounds answer complete false, fewer than 3" \
			"$([ "$incomplete" -lt 3 ] && echo yes || echo no)" yes ;;
	*) check "$l: median $m ms ($range), within $ceiling ms" "$(echo "$m <= $ceiling" | bc)" 1 ;;
	esac
done

say "Result: $fails failed checks"
[ "$fails" = 0 ]
