#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# ratelimit-ci.sh measures cold installs through decant under the default rate limits: P37's perf
# box. Each round runs each client's install twice, alternating which side goes first, with
# rate_limits.disabled first in round 1:
#
#   disabled  rate_limits {"disabled": true}, the baseline
#   limited   no rate_limits in the configuration, so the defaults
#
# The installs are slices 1 to 3's cold installs, each as token A:
#
#   npm     npm ci --prefer-online --ignore-scripts --no-audit --no-fund of lockfiles/ci-load
#   pip     pip download --no-deps -r lockfiles/pip-load/requirements.txt, with no pip cache
#   mvn     mvn -B -q package of lockfiles/maven-package, with an empty local repository
#   dotnet  dotnet restore --no-http-cache of lockfiles/nuget-restore, with an empty package folder
#
#	DECANT_PYTHON=<Python 3.12.0 with pip 26.2.1> scripts/slice-e2e/ratelimit-ci.sh [rounds]
#
# Rounds default to 5. decant reads registry.npmjs.org, pypi.org, Maven Central and nuget.org, and
# every repository runs report-only, because synced advisories block some pinned versions and a
# refusal would end the install. Its OSV source is data/osv-mirror. The first start syncs all four
# exports, and later starts only check them, so no bulk load runs during an install. Each run
# restarts decant on the same database with an empty gateway cache, no cache rows and no blobs.
#
# After each run the script checks that the client exited 0, that decant answered no request with
# 429, and that both limited_ counters are 0. Rows go to $E2E_DIR/rounds.tsv and the summary to
# stdout. A row's in_flight is the gateway's summed request time over the wall time.
E2E_DIR=${E2E_DIR:-data/slice-e2e-limits-ci}
E2E_GW=${E2E_GW:-127.0.0.1:18580}
E2E_API=${E2E_API:-127.0.0.1:18581}
E2E_DEBUG=${E2E_DEBUG:-127.0.0.1:18582}
E2E_MIRROR=${E2E_MIRROR:-127.0.0.1:18584}
E2E_PYPI=https://pypi.org/
E2E_MAVEN=https://repo.maven.apache.org/maven2/
E2E_NUGET=https://api.nuget.org/
export E2E_DIR E2E_GW E2E_API E2E_DEBUG E2E_PYPI E2E_MAVEN E2E_NUGET
# shellcheck source=scripts/slice-e2e/lib.sh
source "$(dirname "$0")/lib.sh"
ROUNDS=${1:-5}
LOCKS=$PWD/scripts/slice-e2e/lockfiles
CLIENTS="npm pip mvn dotnet"
for e in npm PyPI Maven NuGet; do
	[ -f "data/osv-mirror/$e/all.zip" ] || { echo "missing data/osv-mirror/$e: go run ./scripts/osv-mirror build -ecosystem $e" >&2; exit 1; }
done

mirror_pid=""
cleanup() {
	scripts/slice-e2e/serve.sh -stop
	[ -z "$mirror_pid" ] || kill "$mirror_pid" 2>/dev/null || true
	[ -z "${OUT:-}" ] || rm -rf "$OUT"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

go build -o bin/osv-mirror ./scripts/osv-mirror
bin/osv-mirror serve -dir data/osv-mirror -addr "$E2E_MIRROR" > "$E2E_DIR/osv-mirror.log" 2>&1 &
mirror_pid=$!
for _ in $(seq 1 50); do grep -q '^serving ' "$E2E_DIR/osv-mirror.log" && break; sleep 0.1; done
scripts/slice-e2e/serve.sh -stop
scripts/slice-e2e/serve.sh -fresh -osv "http://$E2E_MIRROR" > /dev/null
api PUT /settings -d "$(api GET /settings | jq -c --arg r "$REPO $PREPO $MREPO $NREPO" '.report_only = ($r | split(" ") | map({(.): true}) | add)')" > /dev/null
npm_setup
pip_setup
maven_setup
nuget_setup
maven_settings
nuget_settings

# install CLIENT runs CLIENT's cold install as token A and sets status.
install() {
	local index
	status=0
	case $1 in
	npm)
		rm -rf "${NPMW:?}/cache" "$NPMW/project"
		mkdir -p "$NPMW/project"
		cp "$LOCKS/ci-load/package.json" "$LOCKS/ci-load/package-lock.json" "$NPMW/project/"
		(cd "$NPMW/project" && NPM_CONFIG_USERCONFIG="$NPMW/npmrc-ci-a" NPM_CONFIG_GLOBALCONFIG=/dev/null \
			npm ci --prefer-online --ignore-scripts --no-audit --no-fund) > "$E2E_DIR/run.out" 2>&1 || status=$?
		;;
	pip)
		rm -rf "${PIPW:?}/run"
		mkdir -p "$PIPW/run"
		index=http://__token__:$(token ci-a)@$E2E_GW/$PREPO/simple/
		(cd "$PIPW/run" && HOME=$PIPW/home PIP_CONFIG_FILE=/dev/null PIP_INDEX_URL=$index \
			PIP_NO_CACHE_DIR=1 PIP_NO_INPUT=1 PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_KEYRING_PROVIDER=disabled \
			"$DECANT_PYTHON" -I -m pip download --no-deps -r "$LOCKS/pip-load/requirements.txt") > "$E2E_DIR/run.out" 2>&1 || status=$?
		;;
	mvn)
		rm -rf "${MVNW:?}/repo" "$MVNW/project"
		cp -R "$LOCKS/maven-package" "$MVNW/project"
		(cd "$MVNW/project" && mvn -B -q -s "$MVNW/settings-ci-a.xml" -Dmaven.repo.local="$MVNW/repo" package) > "$E2E_DIR/run.out" 2>&1 || status=$?
		;;
	dotnet)
		rm -rf "${NUGW:?}/project"
		cp -R "$LOCKS/nuget-restore" "$NUGW/project"
		dotnetin ci-a "$NUGW/project" > "$E2E_DIR/run.out"
		;;
	esac
}

# run CLIENT SIDE restarts decant with SIDE's rate_limits and an empty gateway cache, runs the
# install, and sets took and the row's fields.
run() {
	local client=$1 side=$2 logstart start lines
	scripts/slice-e2e/serve.sh -stop
	db "DELETE FROM cache_artifact; DELETE FROM cache_metadata"
	find "$E2E_DIR/blobs/sha256" -type f -delete
	logstart=$(($(wc -l < "$E2E_DIR/serve.log") + 1))
	if [ "$side" = disabled ]; then
		scripts/slice-e2e/serve.sh -osv "http://$E2E_MIRROR" -limits '{"disabled": true}' > /dev/null
	else
		scripts/slice-e2e/serve.sh -osv "http://$E2E_MIRROR" > /dev/null
	fi
	start=$(now)
	install "$client"
	took=$(echo "$(now) - $start" | bc)
	[ "$status" = 0 ] || { echo "$client ($side) exited $status:" >&2; tail -20 "$E2E_DIR/run.out" >&2; exit 1; }
	lines=$(tail -n "+$logstart" "$E2E_DIR/serve.log" | grep 'gateway request' || true)
	requests=$(grep -c . <<<"$lines" || true)
	limited=$(grep -c 'status=429' <<<"$lines" || true)
	statuses=$(grep -oE 'status=[0-9]+' <<<"$lines" | cut -d= -f2 | sort | uniq -c | awk '{printf "%s%s:%s", sep, $2, $1; sep=","}')
	peak=$(cut -d' ' -f2 <<<"$lines" | uniq -c | sort -rn | head -1 | awk '{print $1 + 0}' || true)
	in_flight=$(grep -oE 'ms=[0-9.]+' <<<"$lines" | cut -d= -f2 | awk -v t="$took" '{s += $1} END {printf "%.2f", s / 1000 / t}')
	counters=$(vars | jq -r '.gateway | "\(.limited_consumer)/\(.limited_source)"')
	[ "$limited" = 0 ] && [ "$counters" = 0/0 ] && [ "$requests" -gt 0 ] ||
		{ echo "$client ($side) failed a check: $requests requests, $limited 429s, limited_consumer/limited_source $counters" >&2; exit 1; }
}

say "Setup: npm $(npm --version), $("$DECANT_PYTHON" -I -m pip --version | cut -d' ' -f1-2), $(mvn -v | head -1 | cut -d' ' -f1-3), dotnet SDK $(DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 dotnet --version), $ROUNDS rounds, $(sysctl -n hw.ncpu) cores, uptime: $(uptime)"
printf 'round\tclient\tside\tload\tseconds\trequests\tstatuses\tpeak_per_s\tin_flight\n' > "$E2E_DIR/rounds.tsv"
took_disabled="" took_limited="" requests_disabled="" requests_limited=""
for round in $(seq 1 "$ROUNDS"); do
	order="disabled limited"
	[ $((round % 2)) = 0 ] && order="limited disabled"
	for client in $CLIENTS; do
		for side in $order; do
			load=$(uptime | sed 's/.*load averages*: //')
			run "$client" "$side"
			printf -v "took_$side" %s "$took"
			printf -v "requests_$side" %s "$requests"
			printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$round" "$client" "$side" "$load" "$took" "$requests" "$statuses" "$peak" "$in_flight" >> "$E2E_DIR/rounds.tsv"
			echo "round $round $client $side: ${took}s, $requests requests ($statuses), peak $peak per second, $in_flight in flight, load $load"
		done
		ratio=$(echo "scale=3; $took_limited / $took_disabled" | bc)
		same=yes
		[ "$requests_limited" = "$requests_disabled" ] || same="no: limited $requests_limited, disabled $requests_disabled"
		echo "round $round $client: disabled ${took_disabled}s, limited ${took_limited}s, ratio $ratio, same request count: $same"
		printf 'summary\t%s\t%s\t%s\t%s\t%s\t%s\n' "$round" "$client" "$took_disabled" "$took_limited" "$ratio" "$same" >> "$E2E_DIR/rounds.tsv"
	done
done
say "Ratios, limited over disabled, per client"
for client in $CLIENTS; do
	echo "$client: $(awk -F'\t' -v c="$client" '$1 == "summary" && $3 == c {print $6}' "$E2E_DIR/rounds.tsv" | sort -n | paste -sd' ' -)"
done
