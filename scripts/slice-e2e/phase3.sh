#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# shellcheck disable=SC2153,SC2154 # lib.sh, which shellcheck reads only with -x, sets REPO, status and fails.
# phase3.sh runs P56's live scenarios A to G, phase 3's API end to end, with npm 11.7.0, pip
# 26.2.1, mvn 3.10.2 and dotnet SDK 11.0.100, and prints a transcript. It has P46's setup, as
# people.sh does: two Dex containers through dex.sh, dex1 with alice in devs and dex2 with bob in
# devs and ops, osv-mirror serving data/osv-mirror, one fakeupstream each for registry.npmjs.org,
# pypi.org, files.pythonhosted.org, Maven Central and api.nuget.org, and decant serve (serve.sh
# -fresh -providers) with npm-public, pypi-public, maven-central and nuget-public, none of which
# admits anonymous consumers, so every one requires a credential. dex1:alice is a Developer and
# dex2:bob a Security analyst, and carol is a local Developer who signs in with a password.
# alice and carol each make a pull token for the four repositories, and ci-a pulls with the
# service token that serve.sh makes. decant's first OSV poll reads the mirror, which holds the
# crafted MAL-DECANT-TEST-0001 to 0004 for left-pad, pyjokes, com.github.lalyos:jfiglet 0.0.9 and
# Ardalis.GuardClauses 1.0.1.0.
#
#	DECANT_PYTHON=<Python 3.12.0 with pip 26.2.1> scripts/slice-e2e/phase3.sh [A B C D E F G]
#
# With no argument it runs every scenario. Each of A to F starts from reset.sh, no rules and the
# default settings, with Maven's thresholds at block_at: critical, as maven.sh sets them, so that
# Maven's own plugins resolve. C to F read the traffic of the scenarios before them, so run them
# after A and B. Every install starts from empty client caches: npm ci of a lockfile that pins
# one version, from an empty npm cache, so npm asks decant for the tarball; pip download of a
# requirements file that names the wheel by its decant URL, as lockfiles/pip-pyjokes does, so pip
# asks for the file; mvn dependency:list of a project that depends on one version, with a new
# empty local repository; and dotnet restore of a project that pins one version exactly, with a
# new package folder and no HTTP cache. A refused npm or pip install prints decant's request ID;
# mvn and dotnet print none.
#
#	A. Exceptions. A block rule for everyone holds back one version per client. alice's install
#	   fails, she asks for an exception with a 1-minute lifetime, and bob approves it. Her next
#	   install gets the version and carol's still fails. After the minute alice's install fails
#	   again. A second exception, approved and then revoked by bob, fails her next install. A
#	   request for each crafted MAL- version gets 400 that names malware, and bob's approval of
#	   his own request gets 403.
#	B. Request IDs. alice's refused installs: npm's and pip's printed IDs, and mvn's and dotnet's
#	   from her own audit page for the package. alice and bob read each request, carol gets 404.
#	C. Own events. alice's audit pages list only her events, also with account=ci-a; bob's list
#	   alice's, carol's and ci-a's, and each account's on its own.
#	D. The vulnerability view. alice's pulled view lists exactly the versions of her
#	   artifact_served rows, and each lockfile and the syft SBOM check as explain decides, for
#	   alice, and for carol when bob names her. A block rule scoped to carol tells the two apart.
#	E. Dashboards. Exceptions in every state, report-only would-blocks and fail-open installs,
#	   then every number of the four dashboards against a sqlite3 recount.
#	F. Dry-run. Per client, a dry-run of a block rule on a version that alice and carol pulled
#	   lists both, the rule changes exactly their installs, and a dry-run of deleting it predicts
#	   the reverse, which the deletion makes.
#	G. Earlier slices. It stops everything else and runs slice 1 to 5's end-to-end scripts with
#	   E2E_DIR=$E2E_DIR/g: anonymous.sh (whose H runs slice 1 to 3's), ratelimit.sh, people.sh A
#	   to F and signin.sh. Each script must exit 0 with no failed checks.
#
# Each scenario prints its wall time. The mirror needs go run ./scripts/osv-mirror build for npm
# and for -ecosystem PyPI, Maven and NuGet, and serve.sh needs E2E_OSV_DB (default
# data/osv/live.db). E2E_UP, E2E_PYPI_UP, E2E_FILES_UP, E2E_MAVEN_UP, E2E_NUGET_UP, E2E_MIRROR,
# E2E_DEX1_PORT and E2E_DEX2_PORT move the fakeupstreams, the mirror and the Dex containers.
# Secrets never print.
E2E_DIR=${E2E_DIR:-data/slice-e2e-phase3}
E2E_GW=${E2E_GW:-127.0.0.1:19170}
E2E_API=${E2E_API:-127.0.0.1:19171}
E2E_DEBUG=${E2E_DEBUG:-127.0.0.1:19172}
export E2E_DIR E2E_GW E2E_API E2E_DEBUG
# shellcheck source=scripts/slice-e2e/dex.sh disable=SC1091
source "$(dirname "$0")/dex.sh"
# shellcheck source=scripts/slice-e2e/role-matrix.sh disable=SC1091
source scripts/slice-e2e/role-matrix.sh
# shellcheck source=scripts/slice-e2e/phase3-lib.sh disable=SC1091
source scripts/slice-e2e/phase3-lib.sh
UP=${E2E_UP:-127.0.0.1:19173}
MIRROR=${E2E_MIRROR:-127.0.0.1:19174}
PUP=${E2E_PYPI_UP:-127.0.0.1:19175}
FUP=${E2E_FILES_UP:-127.0.0.1:19176}
MUP=${E2E_MAVEN_UP:-127.0.0.1:19177}
NUP=${E2E_NUGET_UP:-127.0.0.1:19178}
DEX1=${E2E_DEX1_PORT:-5611}
DEX2=${E2E_DEX2_PORT:-5612}
CENTRAL=https://repo.maven.apache.org/maven2
DEP=org.apache.maven.plugins:maven-dependency-plugin:3.11.0
REPOS="$REPO $PREPO $MREPO $NREPO"
CLIENTS="npm pip mvn dotnet"
NAMES='"(dex1:alice|dex2:bob|carol|ci-a)"'
scenarios=${*:-A B C D E F G}
for e in npm PyPI Maven NuGet; do
	[ -f "data/osv-mirror/$e/all.zip" ] || { echo "missing data/osv-mirror/$e: go run ./scripts/osv-mirror build -ecosystem $e" >&2; exit 1; }
done

# stop_all stops decant, every process that start started, and the Dex containers.
stop_all() {
	local f
	scripts/slice-e2e/serve.sh -stop
	for f in "$E2E_DIR"/phase3-*.pid; do
		[ -f "$f" ] || continue
		kill "$(cat "$f")" 2>/dev/null || true
		rm -f "$f"
	done
	dex_stop_all
}
trap 'stop_all; [ -z "${OUT:-}" ] || rm -rf "$OUT"' EXIT
trap 'exit 130' INT TERM

go build -o bin/fakeupstream ./cmd/fakeupstream
go build -o bin/osv-mirror ./scripts/osv-mirror
# start NAME CMD... starts CMD in the background as phase3-NAME, with its stderr in
# $E2E_DIR/phase3-NAME.err, and waits until it says that it listens.
start() {
	local name=phase3-$1
	shift
	"$@" 2> "$E2E_DIR/$name.err" &
	echo $! > "$E2E_DIR/$name.pid"
	for _ in $(seq 1 50); do grep -q listening "$E2E_DIR/$name.err" && return; sleep 0.1; done
	echo "$name did not start" >&2
	exit 1
}
start npm bin/fakeupstream -proxy https://registry.npmjs.org -addr "$UP" -log "$E2E_DIR/phase3-npm.log"
start pypi bin/fakeupstream -proxy https://pypi.org -addr "$PUP" -log "$E2E_DIR/phase3-pypi.log"
start files bin/fakeupstream -proxy https://files.pythonhosted.org -addr "$FUP" -log "$E2E_DIR/phase3-files.log"
start maven bin/fakeupstream -proxy "$CENTRAL" -addr "$MUP" -log "$E2E_DIR/phase3-maven.log"
start nuget bin/fakeupstream -proxy https://api.nuget.org -addr "$NUP" -log "$E2E_DIR/phase3-nuget.log"
bin/osv-mirror serve -dir data/osv-mirror -addr "$MIRROR" > "$E2E_DIR/osv-mirror.log" 2>&1 &
echo $! > "$E2E_DIR/phase3-mirror.pid"
for _ in $(seq 1 50); do curl -s -o /dev/null "http://$MIRROR/" && break; sleep 0.1; done
dex_start dex1 "$DEX1" "$API/auth/dex1/callback" alice:devs
dex_start dex2 "$DEX2" "$API/auth/dex2/callback" bob:devs,ops
export E2E_PYPI=http://$PUP/ E2E_PYPI_FILES=http://$FUP/packages/ E2E_MAVEN=http://$MUP/ E2E_NUGET=http://$NUP/
scripts/slice-e2e/serve.sh -fresh -upstream "http://$UP" -osv "http://$MIRROR" -providers "[$(dex_provider dex1 '{"default_role":"developer"}'),$(
	dex_provider dex2 '{"roles_claim":"groups","role_map":{"ops":"security_analyst"},"default_role":"developer"}')]"
for _ in $(seq 1 100); do [ "$(vars | jq .identity.provider_unavailable)" = 0 ] && break; sleep 0.1; done
# The setups come after serve.sh -fresh, which removes every token file.
npm_setup
pip_setup
maven_setup
nuget_setup

# eco_of, repo_of and package_of map a client to its ecosystem and repository, and a name to the
# form in which decant stores it: PyPI and NuGet names in lower case.
eco_of() { case $1 in npm) echo npm ;; pip) echo pypi ;; mvn) echo maven ;; dotnet) echo nuget ;; esac; }
repo_of() { repository_of "$(eco_of "$1")"; }
package_of() { case $1 in pip | dotnet) tr '[:upper:]' '[:lower:]' <<<"$2" ;; *) echo "$2" ;; esac; }
pulls=0
# consumer_of WHO prints the account whose token $E2E_DIR/token-WHO holds.
consumer_of() { case $1 in alice) echo dex1:alice ;; *) echo "$1" ;; esac; }
# outcome CONSUMER PACKAGE VERSION prints decant's decision on VERSION for CONSUMER since the mark:
# effect, enforced, basis and reason, from the latest artifact event of the version, or, when the
# client asked for no file of it, from the latest version list that withheld or passed it through.
# It prints none when no event names the version.
outcome() {
	local row e en b r effects
	row=$(db "select effect || ' ' || enforced || ' ' || basis || ' ' || reason from audit_event where rowid > $mark
		and consumer_id = '$1' and package = '$2' and version = '$3' and kind like 'artifact_%' order by rowid desc limit 1")
	[ -n "$row" ] || row=$(db "select detail from audit_event where rowid > $mark and consumer_id = '$1' and package = '$2'
		and kind = 'metadata_filtered' order by rowid desc limit 1" | jq -r --arg v "$3" '[.groups[]? | select(.versions | index($v)) | .facts |
		"\(.effect) \(if .enforced then 1 else 0 end) \(.basis) \(.reason)"] | first // empty')
	[ -n "$row" ] || { echo none; return; }
	read -r e en b r <<<"$row"
	effects=(none allow warn block)
	echo "${effects[$e]} $en $b $r"
}
# pull CLIENT WHO NAME VERSION runs CLIENT with the pull token in $E2E_DIR/token-WHO, from empty
# caches, for NAME at VERSION. It keeps the exit status in status, the version that it installed,
# or none, in installed, the request ID that a refusal printed, if any, in rid, and decant's
# decision on the version, from outcome, in effect, enforced, basis and reason. The only pip
# package is six, whose wheels are pure Python.
pull() {
	local client=$1 who=$2 name=$3 version=$4 tag dir file repo
	tag=$client-$who-$((++pulls))
	rid="" installed=none
	mark=$(db "select coalesce(max(rowid), 0) from audit_event")
	case $client in
	npm)
		dir=$NPMW/$tag
		rm -rf "$NPMW/cache" "$dir"
		mkdir -p "$dir"
		jq -n --arg n "$name" --arg v "$version" '{name: "p", version: "1.0.0", dependencies: {($n): $v}}' > "$dir/package.json"
		jq -n --arg n "$name" --arg v "$version" '{name: "p", version: "1.0.0", lockfileVersion: 3, requires: true,
			packages: {"": {name: "p", version: "1.0.0", dependencies: {($n): $v}},
				("node_modules/" + $n): {version: $v, resolved: "https://registry.npmjs.org/\($n)/-/\($n)-\($v).tgz"}}}' > "$dir/package-lock.json"
		npmin "$dir" "$who" ci --no-audit --no-fund
		installed=$(jq -r .version "$dir/node_modules/$name/package.json" 2>/dev/null || echo none)
		rid=$( (grep -oE 'request ID [0-9a-f]{32}' "$OUT/npm.err" || true) | head -1 | cut -d' ' -f3)
		;;
	pip)
		mkdir -p "$PIPW/reqs"
		file=$PIPW/reqs/$tag.txt
		# shellcheck disable=SC2016 # pip expands ${E2E_GW} itself.
		printf '%s @ http://${E2E_GW}/%s/files/%s/%s-%s-py2.py3-none-any.whl\n' "$name" "$PREPO" "$name" "$name" "$version" > "$file"
		echo "requirements: $(cat "$file")"
		pipin "$who" download --no-deps -r "$file"
		installed=$(find "$PIPW/run" -name "$name-*.whl" -exec basename {} \; | sed -E "s/^$name-([^-]+)-.*/\1/" | head -1)
		installed=${installed:-none}
		rid=$( (grep -oE 'decant-refused=[a-z_]+-[0-9a-f]{32}' "$OUT/pip.err" || true) | head -1 | sed -E 's/.*-//')
		;;
	mvn)
		dir=$(mvn_project "$MVNW/$tag" "$name:$version")
		repo=$MVNW/repo-$tag
		rm -rf "$repo"
		mvnin "$who" "$repo" "$dir" "$DEP:list"
		installed=$(sed -nE "s/^\[INFO\] +$name:jar:([^:]+):.*/\1/p" "$OUT/mvn.out" | head -1)
		installed=${installed:-none}
		rm -rf "$repo"
		;;
	dotnet)
		dir=$(nuget_project "$NUGW/$tag" "$name:[$version]")
		dotnetin "$who" "$dir"
		installed=$(restored "$dir" "$name")
		installed=${installed:-none}
		rm -rf "$packages"
		;;
	esac
	read -r effect enforced basis reason <<<"$(outcome "$(consumer_of "$who")" "$(package_of "$client" "$name")" "$version")"
	echo "installed: $installed; decant decided $effect, enforced $enforced, basis $basis, $reason${rid:+; request ID $rid}"
}
failed() { [ "$status" != 0 ] && echo yes || echo no; }
# block_rule CLIENT NAME VERSION writes a rule that blocks NAME's VERSION for everyone in CLIENT's
# repository, prints it, and keeps its ID in rule_id. block_json prints the rule's JSON.
block_json() {
	jq -nc --arg e "$(eco_of "$1")" --arg r "$(repo_of "$1")" --arg n "$(package_of "$1" "$2")" --arg v "$3" '{target: {ecosystem: $e,
		repository: $r, name: {kind: "exact", value: $n}, versions: {exact: [$v]}}, scope: {kind: "everyone"}, action: "block", reason: "phase 3"}'
}
block_rule() {
	echo "\$ curl -X POST $API/rules -d '$(block_json "$@")' # e2e-admin"
	rule_id=$(api POST /rules -d "$(block_json "$@")" | jq -r .id)
	echo "rule $rule_id, generation $(api GET /rules | jq .generation)"
}
# exception_json CLIENT NAME VERSION LIFETIME prints an exception request's JSON.
exception_json() {
	jq -nc --arg r "$(repo_of "$1")" --arg n "$(package_of "$1" "$2")" --arg v "$3" --arg l "$4" \
		'{repository: $r, package: $n, versions: [$v], reason: "phase 3 needs it", expires_in: $l}'
}
generation() { api GET /rules | jq .generation; }
thresholds() { api PUT /settings -d "$(api GET /settings | jq -c '.thresholds.maven = {block_at: "critical", warn_at: "medium"}')" > /dev/null; }
walls=()
# begin ID TITLE starts scenario ID from reset.sh and Maven's thresholds; finish prints its wall
# time.
begin() {
	scenario=$1
	say "$1. $2"
	scripts/slice-e2e/reset.sh
	thresholds
	began=$(now)
}
finish() {
	local took
	took=$(perl -e "printf '%.1f', $(now) - $began")
	echo "scenario $scenario took ${took} s"
	walls+=("$scenario ${took} s")
}
# A_TARGETS and F_TARGETS hold, per client, the package and the version that a rule holds back.
# F's last field is the control version that ci-a installs, which F's rule leaves alone.
A_TARGETS=("npm is-number 7.0.0" "pip six 1.16.0" "mvn com.google.code.gson:gson 2.11.0" "dotnet ByteSize 2.1.0")
F_TARGETS=("npm ms 2.1.3 2.1.2" "pip six 1.17.0 1.16.0" "mvn com.google.code.gson:gson 2.10.1 2.11.0" "dotnet Newtonsoft.Json 13.0.3 13.0.1")
MALWARE=("npm left-pad 1.3.0 0001" "pip pyjokes 0.8.3 0002" "mvn com.github.lalyos:jfiglet 0.0.9 0003" "dotnet Ardalis.GuardClauses 1.0.1 0004")
# target_of CLIENT [TARGETS...] prints CLIENT's entry of A_TARGETS, or of the list given.
target_of() {
	local c=$1 t
	shift
	[ $# -gt 0 ] || set -- "${A_TARGETS[@]}"
	for t in "$@"; do [ "${t%% *}" != "$c" ] || { echo "$t"; return; }; done
}

say "Setup: npm $(npm --version), $("$DECANT_PYTHON" -I -m pip --version | cut -d' ' -f1-2), $(mvn -v | head -1 | cut -d' ' -f1-3), dotnet SDK $(DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 dotnet --version), Dex $DEX_IMAGE on 127.0.0.1:$DEX1 and :$DEX2; OSV from the mirror on $MIRROR"
echo "OSV advisories: $(db "select ecosystem || ' ' || count(*) from osv_advisory group by ecosystem" | paste -sd, -)"
echo "crafted rows: $(db "select advisory_id || ' ' || package || ' ' || versions from osv_affected where advisory_id like 'MAL-DECANT-TEST-%' order by advisory_id" | paste -sd, -)"
check "no repository admits anonymous consumers" "$(for r in $REPOS; do api GET "/repositories/$r/anonymous" | jq -r .enabled; done | sort -u)" false
for p in dex1:alice dex2:bob; do
	check "$p signs in through ${p%%:*}" "$(matrix_sign_in "$p")" 200
done
matrix_person carol developer
check "carol signs in with her password" "$(matrix_sign_in carol)" 200
for p in dex1:alice=developer dex2:bob=security_analyst carol=developer; do
	check "${p%=*} is a ${p#*=}" "$(curl -s -b "$(matrix_jar "${p%=*}")" "$API/me" | jq -c '[.name, .roles]')" "[\"${p%=*}\",[\"${p#*=}\"]]"
done
# mint PERSON FILE makes a pull token for the four repositories with PERSON's session, keeps its
# secret in $E2E_DIR/token-FILE, and prints its ID.
mint() {
	jq -nc --arg r "$REPOS" '{purpose: "pull", repositories: ($r | split(" "))}' |
		curl -sSf -b "$(matrix_jar "$1")" -X POST "$API/me/tokens" -d @- > "$OUT/token"
	(umask 077 && jq -r .secret "$OUT/token" > "$E2E_DIR/token-$2")
	jq -r .id "$OUT/token"
	rm -f "$OUT/token"
}
alice_token=$(mint dex1:alice alice)
carol_token=$(mint carol carol)
echo "pull tokens for $REPOS: alice's $alice_token, carol's $carol_token; ci-a's service token from serve.sh"
for p in alice carol; do
	(umask 077 && printf 'registry=%s/%s/\nupdate-notifier=false\ncache=%s/cache\n//%s/%s/:_authToken=%s\n' \
		"$GW" "$REPO" "$NPMW" "$E2E_GW" "$REPO" "$(token "$p")" > "$NPMW/npmrc-$p")
done
maven_settings alice carol ci-a
nuget_settings alice carol ci-a
ALICE=$(matrix_jar dex1:alice)
BOB=$(matrix_jar dex2:bob)
thresholds
echo "Maven thresholds: $(api GET /settings | jq -c .thresholds.maven)"

if [[ ${BASH_SOURCE[0]} != "$0" ]]; then return 0; fi

if [[ $scenarios == *A* ]]; then
	begin A "Exceptions, with each client"
	for c in $CLIENTS; do
		read -r _ name version <<<"$(target_of "$c")"
		block_rule "$c" "$name" "$version"
		pull "$c" alice "$name" "$version"
		check "$c: alice's install of $name $version fails under the rule" "$(failed) $installed $effect $reason" "yes none block rule_block"
	done
	ids=()
	expires=""
	for c in $CLIENTS; do
		read -r _ name version <<<"$(target_of "$c")"
		say "A. $c: alice asks for an exception with a 1-minute lifetime, and bob approves it"
		as dex1:alice POST /exceptions "$(exception_json "$c" "$name" "$version" 1m)"
		id=$(field id)
		ids+=("$id")
		check "$c: alice's request is requested" "$code $(field requester) $(field state) $(field expires_in)" "201 dex1:alice requested 1m0s"
		as dex2:bob POST "/exceptions/$id/approve"
		approved=$(now)
		expires=$(field expires_at)
		check "$c: bob approves it" "$code $(field state) $(field decided_by)" "200 approved dex2:bob"
		pull "$c" alice "$name" "$version"
		check "$c: alice's next install gets $name $version by the exception's rule" "$status $installed $effect $reason" "0 $version allow rule_allow"
		echo "it finished $(perl -e "printf '%.1f', $(now) - $approved") s after the approval"
		pull "$c" carol "$name" "$version"
		check "$c: carol's install still fails" "$(failed) $installed $effect $reason" "yes none block rule_block"
	done
	gen=$(generation)
	say "A. After the minute"
	expire_wait "$expires"
	i=0
	for c in $CLIENTS; do
		read -r _ name version <<<"$(target_of "$c")"
		as dex1:alice GET "/exceptions/${ids[$i]}"
		i=$((i + 1))
		check "$c: alice reads her exception as expired" "$code $(field state)" "200 expired"
		pull "$c" alice "$name" "$version"
		check "$c: alice's install fails again" "$(failed) $installed $effect $reason" "yes none block rule_block"
	done
	check "the policy generation did not move at the expiries" "$(generation)" "$gen"
	for c in $CLIENTS; do
		read -r _ name version <<<"$(target_of "$c")"
		say "A. $c: a second exception, approved and then revoked by bob"
		as dex1:alice POST /exceptions "$(exception_json "$c" "$name" "$version" 1h)"
		id=$(field id)
		check "$c: alice's second request" "$code $(field state) $(field expires_in)" "201 requested 1h0m0s"
		as dex2:bob POST "/exceptions/$id/approve"
		check "$c: bob approves it" "$code $(field state)" "200 approved"
		pull "$c" alice "$name" "$version"
		check "$c: alice's install gets $name $version" "$status $installed $effect $reason" "0 $version allow rule_allow"
		as dex2:bob POST "/exceptions/$id/revoke" '{"reason":"the upgrade is tested now"}'
		check "$c: bob revokes it" "$code $(field state) $(field revoked_by)" "200 revoked dex2:bob"
		pull "$c" alice "$name" "$version"
		check "$c: alice's next install fails" "$(failed) $installed $effect $reason" "yes none block rule_block"
	done
	say "A. Requests for each crafted MAL- version, and bob's own request"
	for t in "${MALWARE[@]}"; do
		read -r c name version n <<<"$t"
		as dex1:alice POST /exceptions "$(exception_json "$c" "$name" "$version" 1h)"
		check "$c: the request for $name $version gets 400 that names malware" \
			"$code $(jq -r .error "$OUT/body" | grep -c "cannot have an exception: malware (MAL-DECANT-TEST-$n)")" "400 1"
	done
	read -r c name version <<<"$(target_of npm)"
	as dex2:bob POST /exceptions "$(exception_json npm "$name" "$version" 1h)"
	own=$(field id)
	check "bob's own request" "$code $(field requester) $(field state)" "201 dex2:bob requested"
	as dex2:bob POST "/exceptions/$own/approve"
	check "bob's approval of his own request gets 403" "$code $(jq -r .error "$OUT/body")" "403 forbidden: nobody may approve their own exception request"
	as dex2:bob GET "/exceptions/$own"
	check "and it is still requested" "$(field state)" requested
	as dex1:alice GET /exceptions
	check "alice lists her eight exceptions, and not bob's" "$(jq -r '[.exceptions[] | "\(.requester) \(.state)"] | group_by(.) | map("\(.[0]) \(length)") | join(", ")' "$OUT/body")" \
		"dex1:alice expired 4, dex1:alice revoked 4"
	echo "exception events: $(db "select kind || ' ' || actor || ' ' || count(*) from audit_event where kind like 'exception_%' group by kind, actor order by kind" | paste -sd, -)"
	check "the exception events" "$(db "select kind || ' ' || actor || ' ' || count(*) from audit_event where kind like 'exception_%' group by kind, actor order by kind" | paste -sd, -)" \
		"exception_approved dex2:bob 8,exception_requested dex1:alice 8,exception_requested dex2:bob 1,exception_revoked dex2:bob 4"
	revoke_approved dex2:bob
	finish
fi

if [[ $scenarios == *B* ]]; then
	begin B "Request IDs"
	ids=()
	for c in $CLIENTS; do
		read -r _ name version <<<"$(target_of "$c")"
		block_rule "$c" "$name" "$version"
		pull "$c" alice "$name" "$version"
		check "$c: alice's install fails" "$(failed)" yes
		case $c in
		npm)
			check "npm prints the refusal with its request ID" "$(grep -cE "decant refused $name@$version \(rule_block\), request ID $rid$" "$OUT/npm.err")" 1 ;;
		pip)
			check "pip prints the refusal and its request ID" \
				"$(grep -cE "403 Client Error: Forbidden for url: $GW/$PREPO/files/$name/$name-$version-py2.py3-none-any.whl\?decant-refused=rule_block-$rid( |$)" "$OUT/pip.err")" 1 ;;
		mvn)
			check "mvn names the POM it could not transfer, and the 403" \
				"$(grep -cF "Could not transfer artifact $name:pom:$version from/to decant ($GW/$MREPO/): HTTP Status: 403" "$OUT/mvn.out")" 1 ;;
		dotnet)
			check "dotnet prints NU1102" "$(grep -cF "error NU1102: Unable to find package $name with version (= $version)" "$OUT/dotnet.out")" 1 ;;
		esac
		if [ -z "$rid" ]; then
			echo "$c printed no request ID, so alice reads her own audit page for $(package_of "$c" "$name")"
			as dex1:alice GET "/audit?ecosystem=$(eco_of "$c")&package=$(package_of "$c" "$name")&limit=1"
			jq -c '.events[] | {request_id, kind, consumer: .consumer.id, version, decision, detail}' "$OUT/body" | cut -c1-600
			rid=$(jq -r '.events[0].request_id' "$OUT/body")
			check "$c: her page's newest event names a request ID, which the client's output does not hold" \
				"$(grep -cE '^[0-9a-f]{32}$' <<<"$rid") $(grep -c "$rid" "$OUT/$c.out")" "1 0"
		fi
		ids+=("$c $rid")
	done
	echo "request IDs: ${ids[*]}"
	for entry in "${ids[@]}"; do
		read -r c id <<<"$entry"
		read -r _ name version <<<"$(target_of "$c")"
		say "B. $c's request $id"
		as dex1:alice GET "/requests/$id"
		cp "$OUT/body" "$OUT/alice-request"
		jq -c '.events[] | {kind, consumer: .consumer.id, repository, package: .package.name, version, decision: (.decision // null), withheld: [.detail.groups[]? | select(.facts.effect == 3) | {versions, reason: .facts.reason}]}' "$OUT/body" | cut -c1-600
		check "$c: alice reads it, and every event is hers" "$code $(jq -r '[.events[].consumer.id] | unique | join(",")' "$OUT/body")" "200 dex1:alice"
		if [ "$c" = dotnet ]; then
			check "$c: its decision withholds $version by the rule" \
				"$(jq -r --arg v "$version" '[.events[] | select(.kind == "metadata_filtered") | .detail.groups[] | select(.facts.effect == 3 and (.versions | index($v))) | .facts.reason] | unique | join(",")' "$OUT/body")" rule_block
		else
			check "$c: its decision is a refusal by the rule" \
				"$(jq -r --arg v "$version" '[.events[] | select(.version == $v) | "\(.kind) \(.decision.effect) \(.decision.reason)"] | unique | join(",")' "$OUT/body")" "artifact_refused 3 rule_block"
		fi
		as dex2:bob GET "/requests/$id"
		check "$c: bob reads the same request" "$code $(jq -cS . "$OUT/body" | cmp -s - <(jq -cS . "$OUT/alice-request") && echo same)" "200 same"
		as carol GET "/requests/$id"
		check "$c: carol gets 404, as for an unknown ID" "$code $(jq -r .error "$OUT/body")" "404 request \"$id\" not found"
	done
	unknown=$(openssl rand -hex 16)
	as carol GET "/requests/$unknown"
	check "an unknown ID gets the same 404" "$code $(jq -r .error "$OUT/body")" "404 request \"$unknown\" not found"
	finish
fi

# pages NAME QUERY reads every page of GET /api/v1/audit?QUERY with NAME's session, 1,000 events a
# page, into $OUT/events, one event a line, and prints how many pages it read.
pages() {
	local cursor="" n=0
	: > "$OUT/events"
	while :; do
		curl -sSf -G -b "$(matrix_jar "$1")" --data "limit=1000${2:+&$2}" ${cursor:+--data-urlencode "cursor=$cursor"} "$API/audit" > "$OUT/page"
		jq -c '.events[]' "$OUT/page" >> "$OUT/events"
		n=$((n + 1))
		cursor=$(jq -r '.next // empty' "$OUT/page")
		[ -n "$cursor" ] || break
	done
	echo "\$ curl -b <jar of $1> '$API/audit?limit=1000${2:+&$2}' # $n pages, $(wc -l < "$OUT/events" | tr -d ' ') events"
}
consumers() { jq -r '"\(.consumer.id // "") \(.consumer.kind // "")"' "$OUT/events" | sort | uniq -c | awk '{printf "%s%s kind %s: %s", s, $2, $3, $1; s=", "}'; }
own_ids() { jq -r .id "$OUT/events" | sort; }

if [[ $scenarios == *C* ]]; then
	begin C "Own events"
	for who in alice carol ci-a; do
		for c in $CLIENTS; do
			read -r _ name version <<<"$(target_of "$c")"
			pull "$c" "$who" "$name" "$version"
			check "$c: $who installs $name $version" "$status $installed" "0 $version"
		done
	done
	alice_events=$(db "select count(*) from audit_event where consumer_kind = 2 and consumer_id = 'dex1:alice'")
	pages dex1:alice ""
	own_ids > "$OUT/alice-ids"
	echo "consumers: $(consumers)"
	check "alice's pages list only events whose consumer is dex1:alice, a person" "$(jq -r '"\(.consumer.id) \(.consumer.kind)"' "$OUT/events" | sort -u)" "dex1:alice 2"
	check "they list every one of her $alice_events events" "$(wc -l < "$OUT/events" | tr -d ' ')" "$alice_events"
	for q in account=ci-a account=carol; do
		pages dex1:alice "$q"
		check "with $q, alice's pages list the same events" "$(own_ids | diff -q - "$OUT/alice-ids" > /dev/null && echo same)" same
	done
	pages dex1:alice "ecosystem=npm&package=is-number&count=true"
	check "her page of is-number lists only her events of it, and counts them" \
		"$(jq -r '"\(.consumer.id) \(.package.name)"' "$OUT/events" | sort -u) $(wc -l < "$OUT/events" | tr -d ' ') $(jq .count "$OUT/page")" \
		"dex1:alice is-number $(db "select count(*) || ' ' || count(*) from audit_event where consumer_kind = 2 and consumer_id = 'dex1:alice' and ecosystem = 'npm' and package = 'is-number'")"
	pages dex2:bob ""
	echo "consumers: $(consumers)"
	check "bob's pages list every event, $(db "select count(*) from audit_event") of them" "$(wc -l < "$OUT/events" | tr -d ' ')" "$(db "select count(*) from audit_event")"
	check "they list alice's, carol's and ci-a's" "$(jq -r '.consumer.id // empty' "$OUT/events" | LC_ALL=C sort -u | paste -sd' ' -)" "carol ci-a dex1:alice"
	for a in dex1:alice carol ci-a; do
		pages dex2:bob "account=$a&count=true"
		n=$(db "select count(*) from audit_event where consumer_id = '$a'")
		check "with account=$a, bob's pages list only $a's $n events, and count them" \
			"$(jq -r '.consumer.id' "$OUT/events" | sort -u) $(wc -l < "$OUT/events" | tr -d ' ') $(jq .count "$OUT/page")" "$a $n $n"
		check "and $a has some" "$([ "$n" -gt 0 ] && echo yes)" yes
	done
	finish
fi

if [[ $scenarios == *D* ]]; then
	begin D "The vulnerability view"
	echo "a rule that tells alice's and carol's checks apart: chalk 4.1.2, which chalk-debug's lockfile names, blocked for carol"
	rule '{"target":{"ecosystem":"npm","repository":"npm-public","name":{"kind":"exact","value":"chalk"},"versions":{"exact":["4.1.2"]}},"scope":{"kind":"consumer","id":"carol"},"action":"block","reason":"phase 3 scenario D"}'
	echo "\$ curl -b <jar of dex1:alice> $API/pulled"
	curl -sSf -b "$ALICE" "$API/pulled" > "$OUT/pulled.json"
	jq -c '{account, since, severities, versions: (.versions | length), skipped: (.skipped | length),
		by_repository: (.versions | group_by(.repository) | map({(.[0].repository): length}) | add),
		reasons: (.versions | group_by(.decision.reason) | map({(.[0].decision.reason): length}) | add)}' "$OUT/pulled.json"
	echo "the first versions, highest severity first:"
	jq -r '.versions[:8][] | "  \(.severity)\t\(.repository) \(.package.name) \(.version)\t\(.decision.effect) \(.decision.reason)\t\([.decision.findings[] | "\(.id) \(.severity)"] | join("; "))"' "$OUT/pulled.json"
	served dex1:alice > "$OUT/served"
	listed "$OUT/pulled.json" > "$OUT/listed"
	echo "artifact_served rows of dex1:alice name $(wc -l < "$OUT/served" | tr -d ' ') versions: $(cut -d' ' -f1 "$OUT/served" | uniq -c | awk '{printf "%s%s %s", s, $2, $1; s=", "}')"
	check "alice's view lists exactly the versions that her artifact_served rows name" "$(diff "$OUT/served" "$OUT/listed" > /dev/null && echo same || echo differs)" same
	check "and it lists some of each repository's" "$(cut -d' ' -f1 "$OUT/listed" | sort -u | paste -sd' ' -)" "$(echo "$REPOS" | tr ' ' '\n' | sort | paste -sd' ' -)"
	check "every version names her pull token" "$(jq -r '[.versions[].credential] | unique | join(" ")' "$OUT/pulled.json")" "$alice_token"
	check "the view is alice's, and skipped nothing" "$(jq -c '[.account, (.skipped | length)]' "$OUT/pulled.json")" '["dex1:alice",0]'
	check "the severity counts add up to the versions" "$(jq '[.severities[]] | add' "$OUT/pulled.json")" "$(jq '.versions | length' "$OUT/pulled.json")"
	check "rows sort by severity" "$(jq -c '[.versions[].severity | {critical: 5, high: 4, medium: 3, low: 2, unrated: 1, none: 0}[.]] | . == (sort | reverse)' "$OUT/pulled.json")" true
	explained "$OUT/pulled.json" "$ALICE" > "$OUT/explained"
	decisions "$OUT/pulled.json" > "$OUT/decided"
	check "each version decides as explain decides for alice ($(wc -l < "$OUT/explained" | tr -d ' ') decisions)" \
		"$(diff "$OUT/decided" "$OUT/explained" > /dev/null && echo same || echo differs)" same
	curl -sSf -b "$BOB" "$API/pulled?account=dex1:alice" > "$OUT/bob.json"
	check "bob reads the same view of dex1:alice" "$(jq -r .account "$OUT/bob.json") $(listed "$OUT/bob.json" | diff - "$OUT/listed" > /dev/null && echo same || echo differs)" "dex1:alice same"
	curl -sSf -b "$ALICE" "$API/pulled?account=carol" > "$OUT/own.json"
	check "alice's view with account=carol is still her own" "$(jq -r .account "$OUT/own.json") $(listed "$OUT/own.json" | diff - "$OUT/listed" > /dev/null && echo same || echo differs)" "dex1:alice same"
	echo "\$ curl -b <jar of dex2:bob> '$API/pulled?account=carol'"
	curl -sSf -b "$BOB" "$API/pulled?account=carol" > "$OUT/carol.json"
	served carol > "$OUT/served"
	check "bob's view of carol lists exactly the $(wc -l < "$OUT/served" | tr -d ' ') versions that her artifact_served rows name" \
		"$(jq -r .account "$OUT/carol.json") $(listed "$OUT/carol.json" | diff - "$OUT/served" > /dev/null && echo same || echo differs)" "carol same"
	explained "$OUT/carol.json" "$BOB" carol > "$OUT/explained"
	decisions "$OUT/carol.json" > "$OUT/decided"
	check "each version decides as explain decides for carol" "$(diff "$OUT/decided" "$OUT/explained" > /dev/null && echo same || echo differs)" same

	say "D. Lockfile and SBOM checks, for alice, and for carol when bob names her"
	events=$(db "select count(*) from audit_event")
	check_files dex1:alice "$ALICE"
	cp "$OUT/check-chalk-debug.json" "$OUT/alice-chalk.json"
	check_files dex2:bob "$BOB" carol
	chalk() { jq -r '.versions[] | select(.package.name == "chalk" and .version == "4.1.2") | "\(.decision.effect) \(.decision.reason)"' "$1"; }
	check "chalk 4.1.2 in chalk-debug: alice's check allows it, and carol's blocks it by her rule" \
		"$(chalk "$OUT/alice-chalk.json"), $(chalk "$OUT/check-chalk-debug.json")" "allow no_findings, block rule_block"
	check "the checks wrote no event" "$(db "select count(*) from audit_event")" "$events"
	finish
fi

if [[ $scenarios == *E* ]]; then
	begin E "Dashboards"
	defaults=$(api GET /settings)
	# decide VERB ID [BODY] makes bob's decision on ID a second after its request.
	decide() {
		sleep 1
		as dex2:bob POST "/exceptions/$2/$1" "${3:-}"
	}
	say "E. carol's exceptions, one in each state: expired, approved, denied, revoked and requested"
	read -r c name version <<<"$(target_of npm)"
	as carol POST /exceptions "$(exception_json "$c" "$name" "$version" 1m)"
	decide approve "$(field id)"
	expiring=$(field expires_at)
	check "carol's 1-minute exception is approved" "$code $(field state)" "200 approved"
	read -r c name version <<<"$(target_of pip)"
	as carol POST /exceptions "$(exception_json "$c" "$name" "$version" 1h)"
	decide approve "$(field id)"
	check "carol's 1-hour exception is approved" "$code $(field state)" "200 approved"
	read -r c name version <<<"$(target_of mvn)"
	as carol POST /exceptions "$(exception_json "$c" "$name" "$version" 1h)"
	decide deny "$(field id)" '{"reason":"use 2.10.1"}'
	check "carol's third request is denied" "$code $(field state)" "200 denied"
	read -r c name version <<<"$(target_of dotnet)"
	as carol POST /exceptions "$(exception_json "$c" "$name" "$version" 1h)"
	decide approve "$(field id)"
	as dex2:bob POST "/exceptions/$(field id)/revoke"
	check "carol's fourth is approved and then revoked" "$code $(field state)" "200 revoked"
	as carol POST /exceptions "$(exception_json "$c" "$name" "$version" 1h)"
	check "carol's fifth waits for a decision" "$code $(field state)" "201 requested"

	say "E. Report-only would-blocks: each target blocked for everyone, and every repository report-only"
	rules=()
	for c in $CLIENTS; do
		read -r _ name version <<<"$(target_of "$c")"
		block_rule "$c" "$name" "$version"
		rules+=("$rule_id")
	done
	api GET /settings | jq -c --arg r "$REPOS" '.report_only = ($r | split(" ") | map({(.): true}) | add)' | api PUT /settings -d @- > /dev/null
	echo "report_only: $(api GET /settings | jq -c .report_only)"
	for c in $CLIENTS; do
		read -r _ name version <<<"$(target_of "$c")"
		pull "$c" alice "$name" "$version"
		check "$c: alice installs $name $version as a would-block, a block not enforced" "$status $installed $effect $enforced $reason" "0 $version block 0 rule_block"
	done
	say "E. A fail-open window: no rules, and every ecosystem's max_data_age at 1ns"
	for id in "${rules[@]}"; do api DELETE "/rules/$id"; done
	jq -c '.report_only = {} | .max_data_age = {"": "1ns", "maven": "1ns", "nuget": "1ns"}' <<<"$defaults" | api PUT /settings -d @- > /dev/null
	echo "max_data_age: $(api GET /settings | jq -c .max_data_age)"
	for c in $CLIENTS; do
		read -r _ name version <<<"$(target_of "$c")"
		pull "$c" alice "$name" "$version"
		check "$c: alice installs $name $version on stale data, a fail-open pass-through" "$status $installed $effect $basis $reason" "0 $version allow 4 pass_through_stale"
	done
	api PUT /settings -d "$defaults" > /dev/null
	check "the settings are back" "$(api GET /settings | jq -cS .)" "$(jq -cS . <<<"$defaults")"
	expire_wait "$expiring"

	say "E. alice reads the four dashboards"
	read_dashboards dex1:alice "$NAMES"
	say "E. Blocks against a recount of enforced blocks and report-only would-blocks"
	recount_blocks
	check "the blocks hold enforced blocks and report-only would-blocks" "$(jq -r '[.enforced > 0, .report_only > 0] | join(" ")' "$OUT/blocks")" "true true"
	say "E. Fail-open against a recount of unverified decisions that did not block"
	recount_fail_open
	check "the fail-open dashboard holds events" "$(jq '.events > 0' "$OUT/fail-open")" true
	say "E. The advisory impact against sqlite3's served versions and bob's explain of each"
	recount_impact dex2:bob dex1:alice
	echo "impact: versions $(jq .versions "$OUT/impact") of $(jq -r '[.v | split(" ")[0]] | .[0]' "$OUT/explained" | sort | uniq -c | awk '{printf "%s%s %s", s, $2, $1; s=", "}')"
	say "E. Exception turnaround against a recount of policy_exception"
	recount_exceptions
	check "the exceptions hold every state" "$(jq -r '[.states[] > 0] | all' "$OUT/exceptions")" true
	revoke_approved dex2:bob
	finish
fi

if [[ $scenarios == *F* ]]; then
	begin F "Dry-run"
	for t in "${F_TARGETS[@]}"; do
		read -r c name version control <<<"$t"
		p=$(package_of "$c" "$name")
		say "F. $c: $name $version"
		check "$c: nobody pulled $name $version before" "$(db "select count(*) from audit_pulled where package = '$p' and version = '$version'")" 0
		pull "$c" alice "$name" "$version"
		check "$c: alice installs $name $version" "$status $installed $effect" "0 $version allow"
		pull "$c" carol "$name" "$version"
		check "$c: carol installs it" "$status $installed $effect" "0 $version allow"
		pull "$c" ci-a "$name" "$control"
		check "$c: ci-a installs $control, the control" "$status $installed $effect" "0 $control allow"
		dry_run dex2:bob "{\"add\":$(block_json "$c" "$name" "$version")}"
		check "$c: the dry-run lists alice's and carol's $version, and nothing else" "$(changes)" "carol $p@$version allow>block,dex1:alice $p@$version allow>block"
		check "$c: it counts two changes from allow to block" "$(jq -c .changed "$OUT/body")" '[{"before":"allow","after":"block","versions":2}]'
		block_rule "$c" "$name" "$version"
		for who in alice carol; do
			pull "$c" "$who" "$name" "$version"
			check "$c: $who's install of $version now fails, with the predicted effect" "$(failed) $installed $effect $reason" "yes none block rule_block"
		done
		pull "$c" ci-a "$name" "$control"
		check "$c: ci-a's install of $control, which the dry-run left out, still works" "$status $installed $effect" "0 $control allow"
		dry_run dex2:bob "{\"delete\":\"$rule_id\"}"
		check "$c: a dry-run of deleting the rule predicts the reverse for the same two" "$(changes)" "carol $p@$version block>allow,dex1:alice $p@$version block>allow"
		echo "\$ curl -X DELETE $API/rules/$rule_id # e2e-admin"
		api DELETE "/rules/$rule_id"
		for who in alice carol; do
			pull "$c" "$who" "$name" "$version"
			check "$c: $who installs $version again, with the predicted effect" "$status $installed $effect" "0 $version allow"
		done
	done
	finish
fi

if [[ $scenarios == *G* ]]; then
	say "G. Earlier slices, with service tokens, anonymous access and serve.sh's bootstrap"
	began=$(now) scenario=G
	stop_all
	# g NAME CMD... runs CMD with E2E_DIR=$E2E_DIR/g and none of this script's addresses or
	# repository variables, keeps its transcript in $E2E_DIR/g-NAME.txt, prints its result lines
	# and every failed check, the nested scripts' included, and keeps its exit status in got.
	g() {
		local name=$1
		shift
		got=0
		echo "\$ E2E_DIR=$E2E_DIR/g $*"
		env -u E2E_GW -u E2E_API -u E2E_DEBUG -u E2E_PYPI -u E2E_PYPI_FILES -u E2E_MAVEN -u E2E_NUGET -u E2E_NUGET_PRIVATE \
			E2E_DIR="$E2E_DIR/g" "$@" > "$E2E_DIR/g-$name.txt" 2>&1 || got=$?
		grep -E '^FAIL: |^## Result' "$E2E_DIR/g-$name.txt" || true
		echo "(full transcript in $E2E_DIR/g-$name.txt; it exited $got)"
	}
	# passed NAME checks that g's script NAME exited 0 with 0 failed checks.
	passed() { check "$1 exits 0, with 0 failed checks" "$got $(tail -1 "$E2E_DIR/g-$1.txt")" "0 ## Result: 0 failed checks"; }
	g anonymous scripts/slice-e2e/anonymous.sh
	check "nuget.sh ran with 0 failed checks" "$(tail -1 "$E2E_DIR/g/h-nuget.txt")" "## Result: 0 failed checks"
	passed anonymous
	g ratelimit scripts/slice-e2e/ratelimit.sh
	passed ratelimit
	g people scripts/slice-e2e/people.sh A B C D E F
	passed people
	g signin scripts/slice-e2e/signin.sh
	passed signin
	finish
fi

say "Wall times: $(printf '%s, ' ${walls[@]+"${walls[@]}"} | sed 's/, $//')"
say "Result: $fails failed checks"
[ "$fails" = 0 ]
