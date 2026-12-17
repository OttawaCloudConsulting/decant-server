# SPDX-License-Identifier: AGPL-3.0-or-later
# shellcheck shell=bash disable=SC2153,SC2154 # lib.sh, which shellcheck reads only with -x, sets REPO, OUT, status and fails.
# phase3-lib.sh is sourced, after lib.sh and role-matrix.sh, by the sixth slice's live scripts:
# exceptions.sh, vulnview.sh, dashboards.sh and dryrun.sh, and phase3.sh, which runs their
# scenarios with four clients and two Dex providers. It holds what they share.
#
#	as NAME METHOD PATH [BODY]          field NAME
#	expire_wait TIME                    revoke_approved NAME
#	served ACCOUNT                      listed FILE
#	explained FILE JAR [ACCOUNT]        decisions FILE
#	entries FORMAT FILE                 check_files NAME JAR [ACCOUNT]
#	read_dashboards NAME NAMES          recount_blocks
#	recount_fail_open                   recount_impact NAME ACCOUNT
#	recount_exceptions                  dry_run NAME BODY
#	changes                             repository_of ECOSYSTEM
#
# Each function is described where it is defined. Secrets never print.

# as NAME METHOD PATH [BODY] calls the API with the session in NAME's jar, prints the call and the
# status with the error or the exception it answered, and keeps the status in code and the body in
# $OUT/body.
as() {
	echo "\$ curl -b <jar of $1> -X $2 $API$3${4:+ -d $4}"
	code=$(curl -s -o "$OUT/body" -w '%{http_code}' -b "$(matrix_jar "$1")" -X "$2" ${4:+-d "$4"} "$API$3")
	echo "HTTP $code $(jq -c 'def brief: {id, requester, versions, state, expires_in, expires_at, rule} | with_entries(select(.value != null));
		if has("error") then . elif has("exceptions") then [.exceptions[] | brief] elif has("state") then brief else empty end' "$OUT/body" 2>/dev/null ||
		cat "$OUT/body")"
}
field() { jq -r ".$1 // empty" "$OUT/body"; }

# expire_wait TIME waits until 2 seconds after the RFC 3339 time TIME, an exception's expires_at.
expire_wait() {
	local wait_s
	wait_s=$(($(jq -rn --arg t "$1" '$t | sub("\\.[0-9]+Z$"; "Z") | fromdate') - $(date +%s) + 2))
	echo "the exception expires at $1; waiting ${wait_s}s"
	[ "$wait_s" -le 0 ] || sleep "$wait_s"
}

# revoke_approved NAME revokes, with NAME's session, every approved exception, expired ones
# included, which deletes each one's rule. reset.sh deletes every rule, and DELETE refuses an
# exception's, so a script revokes what it approved before a reset.
revoke_approved() {
	local st id
	for st in approved expired; do
		as "$1" GET "/exceptions?state=$st"
		for id in $(jq -r '.exceptions[].id' "$OUT/body"); do as "$1" POST "/exceptions/$id/revoke"; done
	done
	check "no exception's rule is left, so a reset can delete every rule" \
		"$(api GET /rules | jq '[.rules[] | select(.origin | startswith("exception:"))] | length')" 0
}

# repository_of ECOSYSTEM prints the repository that lib.sh names for ECOSYSTEM.
repository_of() {
	case $1 in
	npm) echo "$REPO" ;; pypi) echo "$PREPO" ;; maven) echo "$MREPO" ;; nuget) echo "$NREPO" ;;
	*) echo "phase3-lib: no repository for $1" >&2; return 1 ;;
	esac
}

# served ACCOUNT prints each version that the person ACCOUNT's own artifact_served rows name, as
# repository, ecosystem, package, version and credential, sorted.
served() {
	db "select distinct repo || ' ' || ecosystem || ' ' || package || ' ' || version || ' ' || credential_id from audit_event
		where kind = 'artifact_served' and consumer_id = '$1' and consumer_kind = 2" | LC_ALL=C sort
}
# listed FILE prints the versions of the pulled view in FILE in served's form.
listed() {
	jq -r '.versions[] | "\(.repository) \(.package.ecosystem) \(.package.name) \(.version) \(.credential)"' "$1" | LC_ALL=C sort
}
# explained FILE JAR [ACCOUNT] prints, for each version of the view or check in FILE, explain's
# decision for it, asked with JAR's session for ACCOUNT (by default the session's own), one explain
# call per repository and package. decisions FILE prints the view's own. Each line is a version's
# ecosystem, name, version and decision, with sorted keys.
explained() {
	jq -r --arg api "$API" --arg acct "${3:-}" '[.versions[] | {r: .repository, n: .package.name, v: .version}] | group_by([.r, .n])[] |
		"url = \"\($api)/explain?\(if $acct == "" then "" else "account=\($acct | @uri)&" end)repository=\(.[0].r | @uri)&package=\(.[0].n | @uri)\([.[].v | "&version=\(@uri)"] | join(""))\""' "$1" > "$OUT/urls"
	[ -s "$OUT/urls" ] || return 0
	curl -sSf -b "$2" --config "$OUT/urls" | jq -c -S '.package as $p | .decisions[] | {e: $p.ecosystem, n: $p.name, v: .version, d: .}' | LC_ALL=C sort
}
decisions() { jq -c -S '.versions[] | {e: .package.ecosystem, n: .package.name, v: .version, d: .decision}' "$1" | LC_ALL=C sort; }

# entries FORMAT FILE counts the entries that FILE names, without decant's parser: a
# package-lock's packages but the root, a requirements file's lines that are neither blank nor a
# comment, and an SBOM's components.
entries() {
	case $1 in
	package-lock) jq '[.packages | keys[] | select(. != "")] | length' "$2" ;;
	requirements) grep -cvE '^[[:space:]]*(#|$)' "$2" ;;
	cyclonedx) jq '.components | length' "$2" ;;
	esac
}
# check_files NAME JAR [ACCOUNT] checks every npm and pip lockfile in scripts/slice-e2e/lockfiles/
# and the syft SBOM in internal/lockfile/testdata/ with JAR, the session of NAME, for ACCOUNT (by
# default NAME). Each answer must be ACCOUNT's, every entry that the file names must be in a
# version's entries, but for the one entry decant cannot check in pip-pyjokes (a direct reference)
# and in the SBOM (a component with no package URL), which must be skipped, and every version must
# decide as explain decides for ACCOUNT. Each answer is kept in $OUT/check-<file's directory>.json.
check_files() {
	local name=$1 jar=$2 account=${3:-} f format repo skips
	for f in scripts/slice-e2e/lockfiles/*/package-lock.json scripts/slice-e2e/lockfiles/*/requirements.txt internal/lockfile/testdata/ci-load.syft.cdx.json; do
		case $f in
		*/package-lock.json) format=package-lock repo=$REPO ;;
		*/requirements.txt) format=requirements repo=$PREPO ;;
		*) format=cyclonedx repo=$REPO ;;
		esac
		echo "\$ curl -b <jar of $name> --data-binary @$f '$API/check?format=$format&repository=$repo${account:+&account=$account}'"
		curl -sS -b "$jar" --data-binary "@$f" -o "$OUT/check.json" -w '%{http_code} ' "$API/check?format=$format&repository=$repo${account:+&account=$account}"
		jq -c '{account, versions: (.versions | length), entries: ([.versions[].entries | length] | add), severities,
			reasons: (.versions | group_by(.decision.reason) | map({(.[0].decision.reason): length}) | add), skipped}' "$OUT/check.json" |
			cut -c1-400
		cp "$OUT/check.json" "$OUT/check-$(basename "$(dirname "$f")").json"
		check "$f: the check is for ${account:-$name}" "$(jq -r .account "$OUT/check.json")" "${account:-$name}"
		case $f in */pip-pyjokes/* | *.syft.cdx.json) skips=1 ;; *) skips=0 ;; esac
		check "$f: every entry is in a version, but the $skips skipped" \
			"$(jq -r '"\([.versions[].entries | length] | add // 0) \(.skipped | length)"' "$OUT/check.json")" "$(($(entries "$format" "$f") - skips)) $skips"
		explained "$OUT/check.json" "$jar" "$account" > "$OUT/explained"
		decisions "$OUT/check.json" > "$OUT/decided"
		check "$f: each of $(wc -l < "$OUT/decided" | tr -d ' ') versions decides as explain decides for ${account:-$name}" \
			"$(diff "$OUT/decided" "$OUT/explained" > /dev/null && echo same || echo differs)" same
	done
}

nanos() { perl -MTime::HiRes=time -e 'printf "%d\n", time * 1e9'; }
SEV='{"none":0,"unrated":1,"low":2,"medium":3,"high":4,"critical":5}'
ARTIFACT="kind in ('artifact_served', 'artifact_refused')"
# read_dashboards NAME NAMES reads the four dashboards with NAME's session into $OUT/blocks,
# $OUT/fail-open, $OUT/impact and $OUT/exceptions. Each must answer 200 and match none of the
# extended regular expression NAMES. It keeps the times before and after the reads, in
# nanoseconds, in before and after.
read_dashboards() {
	local d
	before=$(nanos)
	for d in blocks fail-open impact exceptions; do
		as "$1" GET "/dashboards/$d"
		cp "$OUT/body" "$OUT/$d"
		check "$1 reads $d: 200" "$code" 200
		echo "$d: $(jq -c 'with_entries(if .key == "days" then .value |= map(select(.by != [])) else . end)' "$OUT/$d")"
		check "$d names none of $2" "$(grep -cE "$2" "$OUT/$d")" 0
	done
	after=$(nanos)
}
# window prints the bounds of dashboard $1 in nanoseconds, lo and hi.
window() {
	local since until
	read -r since until <<<"$(jq -r '"\(.since | fromdate) \(.until | fromdate)"' "$OUT/$1")"
	echo "$((since * 1000000000)) $((until * 1000000000))"
}
# recount_blocks checks the blocks dashboard against sqlite3's recount of enforced blocks and
# report-only would-blocks over audit_event, never a rollup, in the dashboard's window.
recount_blocks() {
	local got want
	read -r lo hi <<<"$(window blocks)"
	echo "window: $(jq -r '"\(.since) to \(.until), \(.days | length) days"' "$OUT/blocks")"
	got=$(jq -r --argjson sev "$SEV" '.days[] | .day as $d | .by[] | "\($d)|\(.reason)|\($sev[.severity])|\(.enforced)|\(.report_only)"' "$OUT/blocks")
	want=$(db "select date(at / 1000000000, 'unixepoch'), reason, top_severity, sum(enforced = 1), sum(enforced = 0) from audit_event
		where $ARTIFACT and effect = 3 and at >= $lo and at < $hi group by 1, 2, 3 order by 1, 2, 3 desc")
	echo "recount:"
	echo "$want"
	check "blocks by day, reason and severity equal the recount" "$got" "$want"
	check "each day's totals equal the recount, every other day 0" \
		"$(jq -r '.days[] | select(.enforced + .report_only > 0) | "\(.day)|\(.enforced)|\(.report_only)"' "$OUT/blocks")" \
		"$(db "select date(at / 1000000000, 'unixepoch'), sum(enforced = 1), sum(enforced = 0) from audit_event
			where $ARTIFACT and effect = 3 and at >= $lo and at < $hi group by 1 order by 1")"
	check "the blocks dashboard has 30 days" "$(jq '.days | length' "$OUT/blocks")" 30
	check "enforced and report_only total the recount" "$(jq -r '"\(.enforced) \(.report_only)"' "$OUT/blocks")" \
		"$(db "select coalesce(sum(enforced = 1), 0) || ' ' || coalesce(sum(enforced = 0), 0) from audit_event where $ARTIFACT and effect = 3 and at >= $lo and at < $hi")"
	got=$(jq -r --argjson sev "$SEV" '.latest[] | "\(.request_id)|\(.repository)|\(.package.ecosystem)|\(.package.name)|\(.version)|\(.reason)|\($sev[.severity])"' "$OUT/blocks")
	want=$(db "select request_id, repo, ecosystem, package, version, reason, top_severity from audit_event
		where $ARTIFACT and effect = 3 and enforced = 1 and at >= $lo and at < $hi order by at desc, id desc limit 100")
	echo "latest blocks:"
	echo "$got"
	check "the latest blocks equal the recount, newest first" "$got" "$want"
	check "a latest row holds exactly its seven fields" "$(jq -c '[.latest[] | keys] | unique' "$OUT/blocks")" \
		'[["at","package","reason","repository","request_id","severity","version"]]'
}
# recount_fail_open checks the fail-open dashboard against sqlite3's recount of unverified
# decisions that did not block.
recount_fail_open() {
	local got want
	read -r lo hi <<<"$(window fail-open)"
	got=$(jq -r '.days[] | .day as $d | .by[] | "\($d)|\(.reason)|\(.events)"' "$OUT/fail-open")
	want=$(db "select date(at / 1000000000, 'unixepoch'), reason, count(*) from audit_event
		where $ARTIFACT and basis = 4 and effect <> 3 and at >= $lo and at < $hi group by 1, 2 order by 1, 2")
	echo "recount:"
	echo "$want"
	check "fail-open by day and reason equals the recount" "$got" "$want"
	check "each day's total equals the recount, every other day 0" \
		"$(jq -r '.days[] | select(.events > 0) | "\(.day)|\(.events)"' "$OUT/fail-open")" \
		"$(db "select date(at / 1000000000, 'unixepoch'), count(*) from audit_event
			where $ARTIFACT and basis = 4 and effect <> 3 and at >= $lo and at < $hi group by 1 order by 1")"
	check "events totals the recount" "$(jq .events "$OUT/fail-open")" \
		"$(db "select count(*) from audit_event where $ARTIFACT and basis = 4 and effect <> 3 and at >= $lo and at < $hi")"
	check "no fail-closed event is among them" "$(jq '[.latest[] | select(.reason | startswith("unverified_"))] | length' "$OUT/fail-open")" 0
	got=$(jq -r --argjson sev "$SEV" '.latest[] | "\(.request_id)|\(.repository)|\(.package.name)|\(.version)|\(.reason)|\($sev[.severity])"' "$OUT/fail-open")
	want=$(db "select request_id, repo, package, version, reason, top_severity from audit_event
		where $ARTIFACT and basis = 4 and effect <> 3 and at >= $lo and at < $hi order by at desc, id desc limit 100")
	check "the latest fail-open events equal the recount, newest first" "$got" "$want"
}
# recount_impact NAME ACCOUNT checks the advisory impact against sqlite3's distinct served versions,
# each one's top severity from NAME's explain for ACCOUNT in the repository of its ecosystem,
# because matching an advisory's ranges is Go code that sqlite3 cannot recount. The explained
# versions are kept in $OUT/explained.
recount_impact() {
	local eco name versions q v
	read -r lo hi <<<"$(window impact)"
	: > "$OUT/explained"
	while IFS='|' read -r eco name versions; do
		q="account=$2&repository=$(repository_of "$eco")&package=$name"
		for v in ${versions//,/ }; do q+="&version=$v"; done
		curl -sSf -b "$(matrix_jar "$1")" "$API/explain?$q" | jq -c --arg e "$eco" --arg n "$name" '.decisions[] |
			{v: "\($e) \($n)@\(.version)", data, top: ([.findings[]?.severity] | map({unrated: 1, low: 2, medium: 3, high: 4, critical: 5}[.]) | max // 0)}' >> "$OUT/explained"
	done < <(db "select ecosystem, package, group_concat(version) from (select distinct ecosystem, package, version from audit_event
		where kind = 'artifact_served' and at >= $lo and at < $hi) group by 1, 2")
	echo "served versions explained now: $(jq -sc 'map("\(.v) \(.top) \(.data)")' "$OUT/explained" | cut -c1-1500)"
	check "versions equal the recount's distinct served versions" "$(jq .versions "$OUT/impact")" "$(wc -l < "$OUT/explained" | tr -d ' ')"
	check "severities equal the recount by explain's top severity" "$(jq -cS --argjson sev "$SEV" '.severities | to_entries | map({($sev[.key] | tostring): .value}) | add' "$OUT/impact")" \
		"$(jq -scS '[range(0; 6) as $s | {($s | tostring): map(select(.top == $s)) | length}] | add' "$OUT/explained")"
	check "incomplete equals the recount" "$(jq .incomplete "$OUT/impact")" "$(jq -s 'map(select(.data != "complete")) | length' "$OUT/explained")"
}
# recount_exceptions checks the exception turnaround against sqlite3's recount of policy_exception.
# A turnaround's Go duration is turned into nanoseconds to match the recount's, and the longest wait
# must fall between the recount's bounds before and after read_dashboards.
recount_exceptions() {
	local in_window ns times waiting oldest longest
	read -r lo hi <<<"$(window exceptions)"
	in_window="requested_at >= $lo and requested_at < $hi"
	check "states equal the recount" "$(jq -r '.states | to_entries | map(select(.value > 0) | "\(.key)|\(.value)") | sort | .[]' "$OUT/exceptions")" \
		"$(db "select iif(state = 'approved' and expires_at <= $before, 'expired', state), count(*) from policy_exception where $in_window group by 1 order by 1")"
	check "total and decided equal the recount" "$(jq -r '"\(.total) \(.decided)"' "$OUT/exceptions")" \
		"$(db "select count(*) || ' ' || coalesce(sum(decided_at > 0), 0) from policy_exception where $in_window")"
	# ns turns a Go duration into nanoseconds.
	ns='def ns: capture("^((?<h>[0-9]+)h)?((?<m>[0-9]+)m)?(?<s>[0-9.]+)(?<u>[mµn]?)s$") |
		(((.h // "0") | tonumber) * 3600 + ((.m // "0") | tonumber) * 60) * 1000000000 + ((.s | tonumber) * {"": 1000000000, "m": 1000000, "µ": 1000, "n": 1}[.u] | round);'
	times=$(db "select decided_at - requested_at from policy_exception where $in_window and decided_at > 0 order by 1")
	echo "turnarounds in ns: $(echo "$times" | paste -sd' ' -)"
	check "the median and slowest turnaround equal the recount's" \
		"$(jq -r "$ns"' "\(.median_turnaround | ns) \(.slowest_turnaround | ns)"' "$OUT/exceptions")" \
		"$(echo "$times" | awk '{v[NR] = $1} END {printf "%d %d\n", NR % 2 ? v[(NR + 1) / 2] : int((v[NR / 2] + v[NR / 2 + 1]) / 2), v[NR]}')"
	read -r waiting oldest <<<"$(db "select count(*), coalesce(min(requested_at), 0) from policy_exception where state = 'requested'" | tr '|' ' ')"
	check "waiting equals the recount" "$(jq .waiting "$OUT/exceptions")" "$waiting"
	if [ "$waiting" -gt 0 ]; then
		longest=$(jq -r "$ns"' .longest_wait | ns' "$OUT/exceptions")
		check "the longest wait falls between the recount's before and after the read" \
			"$([ "$longest" -ge $((before - oldest)) ] && [ "$longest" -le $((after - oldest)) ] && echo yes)" yes
	fi
}

# dry_run NAME BODY runs NAME's dry-run of BODY, prints its summary, and checks that it answered
# 200, complete, with every consumer-package that audit_pulled holds decided, and that the
# generation and the rules are as they were. BODY's rule must be scoped to everyone.
dry_run() {
	local gen rules all
	gen=$(api GET /rules | jq -c '[.generation, (.rules | map(.id))]')
	as "$1" POST /rules/dry-run "$2"
	jq -c '{generation, since, complete, coverage, versions, changed, skipped}' "$OUT/body"
	jq -r '.changes[] | "  \(.consumer.id) kind \(.consumer.kind) through \(.consumer.credential): \(.package.name) \(.version) \(.before.effect) \(.before.reason) -> \(.after.effect) \(.after.reason)"' "$OUT/body"
	check "the dry-run answers 200" "$code" 200
	all=$(db "select count(*) from (select distinct consumer_kind, consumer_id, credential_id, repo, ecosystem, package from audit_pulled)")
	check "it is complete, and decided every consumer-package of audit_pulled" "$(jq -c '[.complete, .coverage.decided, .coverage.total]' "$OUT/body")" "[true,$all,$all]"
	rules=$(api GET /rules | jq -c '[.generation, (.rules | map(.id))]')
	check "the generation and the rules are as they were" "$rules" "$gen"
}
# changes prints the dry-run's changes as "consumer package@version before>after", sorted.
changes() { jq -r '.changes[] | "\(.consumer.id) \(.package.name)@\(.version) \(.before.effect)>\(.after.effect)"' "$OUT/body" | sort | paste -sd, -; }
