#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# shellcheck disable=SC2153,SC2154 # lib.sh, which shellcheck reads only with -x, sets REPO, status and fails.
# vulnview.sh runs P53's live scenario, the vulnerability view of decision 9 and 12 of the sixth
# slice, with npm 11.7.0, pip 26.2.1, mvn 3.10.2 and dotnet SDK 11.0.100, and prints a
# transcript.
#
#	DECANT_PYTHON=<Python 3.12.0 with pip 26.2.1> scripts/slice-e2e/vulnview.sh
#
# It has P46's setup, as people.sh does: two Dex containers through dex.sh, dex1 with alice in
# devs and dex2 with bob in devs and ops, osv-mirror serving data/osv-mirror, one fakeupstream
# each for registry.npmjs.org, pypi.org, files.pythonhosted.org, Maven Central and api.nuget.org,
# and decant serve (serve.sh -fresh -providers) with npm-public, pypi-public, maven-central and
# nuget-public, none of which admits anonymous consumers. dex1:alice is a Developer and dex2:bob a
# Security analyst. alice signs in through Dex and makes a pull token for the four repositories,
# and each client sends it, from an empty cache: npm ci of lockfiles/chalk-debug, pip download of
# lockfiles/pip-requests, mvn dependency:list of a project with no dependency, whose plugins
# resolve through decant, and dotnet restore of lockfiles/nuget-restore. Maven's thresholds are
# block_at: critical, as people.sh sets them, so that the plugins resolve.
#
# Then alice's GET /api/v1/pulled must list exactly the versions, by repository, package, version
# and credential, that her artifact_served rows name, and each must decide as explain decides for
# her. bob reads the same view with account=dex1:alice, and alice's own view stays hers whatever
# account says. Last, alice checks every npm and pip lockfile in scripts/slice-e2e/lockfiles/ and
# the syft SBOM in internal/lockfile/testdata/. Every entry that the file names must be in a
# version's entries or in skipped, and every version must decide as explain decides for alice, one
# explain call per package. The checks must write no event.
#
# The mirror needs go run ./scripts/osv-mirror build for npm and for -ecosystem PyPI, Maven and
# NuGet, and serve.sh needs E2E_OSV_DB (default data/osv/live.db). E2E_UP, E2E_PYPI_UP,
# E2E_FILES_UP, E2E_MAVEN_UP, E2E_NUGET_UP, E2E_MIRROR, E2E_DEX1_PORT and E2E_DEX2_PORT move the
# fakeupstreams, the mirror and the Dex containers. Secrets never print.
E2E_DIR=${E2E_DIR:-data/slice-e2e-vulnview}
E2E_GW=${E2E_GW:-127.0.0.1:19140}
E2E_API=${E2E_API:-127.0.0.1:19141}
E2E_DEBUG=${E2E_DEBUG:-127.0.0.1:19142}
export E2E_DIR E2E_GW E2E_API E2E_DEBUG
# shellcheck source=scripts/slice-e2e/dex.sh disable=SC1091
source "$(dirname "$0")/dex.sh"
# shellcheck source=scripts/slice-e2e/role-matrix.sh disable=SC1091
source scripts/slice-e2e/role-matrix.sh
# shellcheck source=scripts/slice-e2e/phase3-lib.sh disable=SC1091
source scripts/slice-e2e/phase3-lib.sh
UP=${E2E_UP:-127.0.0.1:19143}
MIRROR=${E2E_MIRROR:-127.0.0.1:19144}
PUP=${E2E_PYPI_UP:-127.0.0.1:19145}
FUP=${E2E_FILES_UP:-127.0.0.1:19146}
MUP=${E2E_MAVEN_UP:-127.0.0.1:19147}
NUP=${E2E_NUGET_UP:-127.0.0.1:19148}
DEX1=${E2E_DEX1_PORT:-5591}
DEX2=${E2E_DEX2_PORT:-5592}
CENTRAL=https://repo.maven.apache.org/maven2
DEP=org.apache.maven.plugins:maven-dependency-plugin:3.11.0
LOCKS=scripts/slice-e2e/lockfiles
REPOS="$REPO $PREPO $MREPO $NREPO"
for e in npm PyPI Maven NuGet; do
	[ -f "data/osv-mirror/$e/all.zip" ] || { echo "missing data/osv-mirror/$e: go run ./scripts/osv-mirror build -ecosystem $e" >&2; exit 1; }
done

stop_all() {
	local f
	scripts/slice-e2e/serve.sh -stop
	for f in "$E2E_DIR"/vulnview-*.pid; do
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
# start NAME CMD... starts CMD in the background as vulnview-NAME, with its stderr in
# $E2E_DIR/vulnview-NAME.err, and waits until it says that it listens.
start() {
	local name=vulnview-$1
	shift
	"$@" 2> "$E2E_DIR/$name.err" &
	echo $! > "$E2E_DIR/$name.pid"
	for _ in $(seq 1 50); do grep -q listening "$E2E_DIR/$name.err" && return; sleep 0.1; done
	echo "$name did not start" >&2
	exit 1
}
start npm bin/fakeupstream -proxy https://registry.npmjs.org -addr "$UP" -log "$E2E_DIR/vulnview-npm.log"
start pypi bin/fakeupstream -proxy https://pypi.org -addr "$PUP" -log "$E2E_DIR/vulnview-pypi.log"
start files bin/fakeupstream -proxy https://files.pythonhosted.org -addr "$FUP" -log "$E2E_DIR/vulnview-files.log"
start maven bin/fakeupstream -proxy "$CENTRAL" -addr "$MUP" -log "$E2E_DIR/vulnview-maven.log"
start nuget bin/fakeupstream -proxy https://api.nuget.org -addr "$NUP" -log "$E2E_DIR/vulnview-nuget.log"
bin/osv-mirror serve -dir data/osv-mirror -addr "$MIRROR" > "$E2E_DIR/osv-mirror.log" 2>&1 &
echo $! > "$E2E_DIR/vulnview-mirror.pid"
for _ in $(seq 1 50); do curl -s -o /dev/null "http://$MIRROR/" && break; sleep 0.1; done
dex_start dex1 "$DEX1" "$API/auth/dex1/callback" alice:devs
dex_start dex2 "$DEX2" "$API/auth/dex2/callback" bob:devs,ops
export E2E_PYPI=http://$PUP/ E2E_PYPI_FILES=http://$FUP/packages/ E2E_MAVEN=http://$MUP/ E2E_NUGET=http://$NUP/
scripts/slice-e2e/serve.sh -fresh -upstream "http://$UP" -osv "http://$MIRROR" -providers "[$(dex_provider dex1 '{"default_role":"developer"}'),$(
	dex_provider dex2 '{"roles_claim":"groups","role_map":{"ops":"security_analyst"},"default_role":"developer"}')]"
for _ in $(seq 1 100); do [ "$(vars | jq .identity.provider_unavailable)" = 0 ] && break; sleep 0.1; done
npm_setup
pip_setup
maven_setup
nuget_setup

say "Setup: npm $(npm --version), $("$DECANT_PYTHON" -I -m pip --version | cut -d' ' -f1-2), $(mvn -v | head -1 | cut -d' ' -f1-3), dotnet SDK $(DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 dotnet --version), Dex $DEX_IMAGE on 127.0.0.1:$DEX1 and :$DEX2; OSV from the mirror on $MIRROR"
echo "OSV advisories: $(db "select ecosystem || ' ' || count(*) from osv_advisory group by ecosystem" | paste -sd, -)"
check "no repository admits anonymous consumers" "$(for r in $REPOS; do api GET "/repositories/$r/anonymous" | jq -r .enabled; done | sort -u)" false
for p in dex1:alice dex2:bob; do
	check "$p signs in through ${p%%:*}" "$(matrix_sign_in "$p")" 200
done
ALICE=$(matrix_jar dex1:alice)
BOB=$(matrix_jar dex2:bob)
check "dex1:alice is a Developer" "$(curl -s -b "$ALICE" "$API/me" | jq -c '[.name, .roles]')" '["dex1:alice",["developer"]]'
check "dex2:bob is a Security analyst" "$(curl -s -b "$BOB" "$API/me" | jq -c '[.name, .roles]')" '["dex2:bob",["security_analyst"]]'
jq -nc --arg r "$REPOS" '{purpose: "pull", repositories: ($r | split(" "))}' |
	curl -sSf -b "$ALICE" -X POST "$API/me/tokens" -d @- > "$OUT/token"
(umask 077 && jq -r .secret "$OUT/token" > "$E2E_DIR/token-alice")
credential=$(jq -r .id "$OUT/token")
rm -f "$OUT/token"
echo "alice's pull token: $credential, for $REPOS"
(umask 077 && printf 'registry=%s/%s/\nupdate-notifier=false\ncache=%s/cache\n//%s/%s/:_authToken=%s\n' \
	"$GW" "$REPO" "$NPMW" "$E2E_GW" "$REPO" "$(token alice)" > "$NPMW/npmrc-alice")
maven_settings alice
nuget_settings alice
api PUT /settings -d "$(api GET /settings | jq -c '.thresholds.maven = {block_at: "critical", warn_at: "medium"}')" > /dev/null

say "Installs with alice's token, each from an empty cache"
rm -rf "${NPMW:?}/cache" "$NPMW/chalk-debug"
mkdir -p "$NPMW/chalk-debug"
cp "$LOCKS/chalk-debug/package.json" "$LOCKS/chalk-debug/package-lock.json" "$NPMW/chalk-debug/"
npmin "$NPMW/chalk-debug" alice ci --no-audit --no-fund
check "npm ci of chalk-debug" "$status" 0
pipin alice download --no-deps -r "$PWD/$LOCKS/pip-requests/requirements.txt"
check "pip download of pip-requests" "$status" 0
dir=$(mvn_project "$MVNW/vulnview")
mvnin alice "$MVNW/repo" "$dir" "$DEP:list"
check "mvn dependency:list resolves its plugins" "$status" 0
mkdir -p "$NUGW/nuget-restore"
cp "$LOCKS/nuget-restore/nuget-restore.csproj" "$NUGW/nuget-restore/"
dotnetin alice "$NUGW/nuget-restore"
check "dotnet restore of nuget-restore" "$status" 0

say "alice's pulled view"
echo "\$ curl -b <jar of dex1:alice> $API/pulled"
curl -sSf -b "$ALICE" "$API/pulled" > "$OUT/pulled.json"
jq -c '{account, since, severities, versions: (.versions | length), skipped: (.skipped | length),
	by_repository: (.versions | group_by(.repository) | map({(.[0].repository): length}) | add),
	reasons: (.versions | group_by(.decision.reason) | map({(.[0].decision.reason): length}) | add)}' "$OUT/pulled.json"
echo "the first versions, highest severity first:"
jq -r '.versions[:8][] | "  \(.severity)\t\(.repository) \(.package.name) \(.version)\t\(.decision.effect) \(.decision.reason)\t\([.decision.findings[] | "\(.id) \(.severity) fixed in \(.fixed_in // [] | join(","))"] | join("; "))"' "$OUT/pulled.json"
served dex1:alice > "$OUT/served"
listed "$OUT/pulled.json" > "$OUT/listed"
echo "artifact_served rows of dex1:alice name $(wc -l < "$OUT/served" | tr -d ' ') versions: $(cut -d' ' -f1 "$OUT/served" | uniq -c | awk '{printf "%s%s %s", s, $2, $1; s=", "}')"
check "the view lists exactly the versions that alice's artifact_served rows name" "$(diff "$OUT/served" "$OUT/listed" > /dev/null && echo same || echo differs)" same
check "and it lists some of each repository's" "$(cut -d' ' -f1 "$OUT/listed" | sort -u | paste -sd' ' -)" "$(echo "$REPOS" | tr ' ' '\n' | sort | paste -sd' ' -)"
check "every version names her pull token" "$(jq -r '[.versions[].credential] | unique | join(" ")' "$OUT/pulled.json")" "$credential"
check "the view is alice's" "$(jq -r .account "$OUT/pulled.json")" dex1:alice
check "it skipped nothing" "$(jq '.skipped | length' "$OUT/pulled.json")" 0
check "the severity counts add up to the versions" "$(jq '[.severities[]] | add' "$OUT/pulled.json")" "$(jq '.versions | length' "$OUT/pulled.json")"
check "rows sort by severity" "$(jq -c '[.versions[].severity | {critical: 5, high: 4, medium: 3, low: 2, unrated: 1, none: 0}[.]] | . == (sort | reverse)' "$OUT/pulled.json")" true

explained "$OUT/pulled.json" "$ALICE" > "$OUT/explained"
decisions "$OUT/pulled.json" > "$OUT/decided"
check "each version decides as explain decides for alice ($(wc -l < "$OUT/explained" | tr -d ' ') decisions)" \
	"$(diff "$OUT/decided" "$OUT/explained" > /dev/null && echo same || echo differs)" same

curl -sSf -b "$BOB" "$API/pulled?account=dex1:alice" > "$OUT/bob.json"
check "bob, a Security analyst, reads the same view of dex1:alice" "$(jq -r .account "$OUT/bob.json") $(listed "$OUT/bob.json" | diff - "$OUT/listed" > /dev/null && echo same || echo differs)" "dex1:alice same"
curl -sSf -b "$ALICE" "$API/pulled?account=dex2:bob" > "$OUT/own.json"
check "alice's view with account=dex2:bob is still her own" "$(jq -r .account "$OUT/own.json") $(listed "$OUT/own.json" | diff - "$OUT/listed" > /dev/null && echo same || echo differs)" "dex1:alice same"
check "bob's own view is empty" "$(curl -sSf -b "$BOB" "$API/pulled" | jq -c '[.account, (.versions | length)]')" '["dex2:bob",0]'

say "alice's lockfile and SBOM checks"
events=$(db "select count(*) from audit_event")
check_files dex1:alice "$ALICE"
check "the checks wrote no event" "$(db "select count(*) from audit_event")" "$events"

say "Result: $fails failed checks"
[ "$fails" = 0 ]
