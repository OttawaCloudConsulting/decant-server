# SPDX-License-Identifier: AGPL-3.0-or-later
# shellcheck shell=bash disable=SC2034
# lib.sh is sourced by the slice-e2e scripts. It moves to the repository root, so every path
# below is relative to it. Ports and the data directory can be moved with the E2E_* variables.
# E2E_PYPI, when set, is the index that serve.sh gives the repository pypi-public, and
# E2E_PYPI_FILES the base it fetches files.pythonhosted.org's files from. E2E_MAVEN, when set, is
# the upstream that serve.sh gives the repository maven-central, E2E_NUGET the one it gives
# nuget-public, and E2E_NUGET_PRIVATE the one it gives nuget-private.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
E2E_DIR=${E2E_DIR:-data/slice-e2e}
E2E_GW=${E2E_GW:-127.0.0.1:18180}
E2E_API=${E2E_API:-127.0.0.1:18181}
E2E_DEBUG=${E2E_DEBUG:-127.0.0.1:18182}
E2E_PYPI=${E2E_PYPI:-}
E2E_PYPI_FILES=${E2E_PYPI_FILES:-https://files.pythonhosted.org/packages/}
E2E_MAVEN=${E2E_MAVEN:-}
E2E_NUGET=${E2E_NUGET:-}
E2E_NUGET_PRIVATE=${E2E_NUGET_PRIVATE:-}
API=http://$E2E_API/api/v1
GW=http://$E2E_GW
REPO=npm-public
PREPO=pypi-public
MREPO=maven-central
NREPO=nuget-public
NPRIVATE=nuget-private
mkdir -p "$E2E_DIR"

# api sends an admin request: api METHOD PATH [curl args...].
api() {
	local method=$1 path=$2
	shift 2
	curl -sSf -X "$method" -H "Authorization: Bearer $(cat "$E2E_DIR/admin-token")" "$@" "$API$path"
}
vars() { curl -sSf "http://$E2E_DEBUG/debug/vars"; }
token() { cat "$E2E_DIR/token-$1"; }
db() { sqlite3 -cmd '.timeout 5000' "$E2E_DIR/decant.db" "$@"; }
now() { perl -MTime::HiRes=time -e 'printf "%.3f\n", time'; }
# pct turns two audit.commit_wait bucket lists from /debug/vars into the count, p50, p95 and p99
# of the waits between them, tab-separated. Percentiles interpolate inside the buckets.
pct() {
	jq -rn --argjson a "$1" --argjson b "$2" '
		[range(0; $a | length) | {le: $a[.].le_ms, n: ($b[.].count - $a[.].count)}] as $d
		| ($d | map(.n) | add) as $total
		| def q($p): ($p * $total) as $want
			| reduce range(0; $d | length) as $i ({cum: 0, v: null};
				if .v != null then . else
					(.cum + $d[$i].n) as $c
					| if $c >= $want and $d[$i].n > 0 then
						(if $i == 0 then 0 else ($d[$i - 1].le | tonumber) end) as $lo
						| .v = (if $d[$i].le == "+Inf" then ">\($lo)" else
							($lo + (($d[$i].le | tonumber) - $lo) * (($want - .cum) / $d[$i].n) | . * 100 | round / 100 | tostring) end)
					else .cum = $c end
				end) | .v;
		"\($total)\t\(q(0.5))\t\(q(0.95))\t\(q(0.99))"'
}

# npm_setup prepares the scenario scripts' npm runs: npm works in NPMW (E2E_NPM, default
# $E2E_DIR/npm) with its own cache and an npmrc per account, and keeps its last output in OUT.
# Secrets never print. check counts failures in fails. Each setup makes OUT only when no other
# setup has, so a script can call several.
npm_setup() {
	NPMW=${E2E_NPM:-$E2E_DIR/npm}
	mkdir -p "$NPMW/project"
	NPMW=$(cd "$NPMW" && pwd)
	OUT=${OUT:-$(mktemp -d "${TMPDIR:-/tmp}/slice-e2e.XXXXXX")}
	fails=0
	for a in ci-a ci-b; do
		(umask 077 && printf 'registry=%s/%s/\n//%s/%s/:_authToken=%s\nupdate-notifier=false\ncache=%s/cache\n' \
			"$GW" "$REPO" "$E2E_GW" "$REPO" "$(token $a)" "$NPMW" > "$NPMW/npmrc-$a")
	done
	printf 'registry=%s/%s/\nupdate-notifier=false\ncache=%s/cache\n' "$GW" "$REPO" "$NPMW" > "$NPMW/npmrc-no-token"
}

say() { printf '\n## %s\n' "$*"; }
check() {
	if [ "$2" = "$3" ]; then echo "ok: $1"; else echo "FAIL: $1: got $2, want $3"; fails=$((fails + 1)); fi
}
# npmin DIR ACCOUNT ARGS... runs npm in DIR with ACCOUNT's npmrc, prints the command and its
# output, and keeps stdout in $OUT/npm.out, stderr in $OUT/npm.err and the exit status in status.
npmin() {
	local dir=$1 a=$2
	shift 2
	echo "\$ npm $* # token of $a"
	status=0
	(cd "$dir" && NPM_CONFIG_USERCONFIG="$NPMW/npmrc-$a" NPM_CONFIG_GLOBALCONFIG=/dev/null npm "$@") > "$OUT/npm.out" 2> "$OUT/npm.err" || status=$?
	if [ "$(wc -l < "$OUT/npm.out")" -le 40 ]; then cat "$OUT/npm.out"; else echo "($(wc -l < "$OUT/npm.out" | tr -d ' ') lines of output)"; fi
	grep -v '^npm error A complete log of this run' "$OUT/npm.err" || true
	[ "$status" = 0 ] || echo "(npm exited $status)"
}
# rule adds a rule from its JSON and prints it.
rule() {
	echo "\$ curl -X POST $API/rules -d '$1'"
	api POST /rules -d "$1" | jq -c '{id, action, scope, versions: .target.versions}'
}
# npmv ACCOUNT ARGS... runs npm in the empty project.
npmv() { npmin "$NPMW/project" "$@"; }

pip_setup() {
	local got
	got=$("${DECANT_PYTHON:?DECANT_PYTHON must name a Python 3.12.0 with pip 26.2.1}" -I -c 'import platform, pip; print(platform.python_version(), pip.__version__)')
	[ "$got" = "3.12.0 26.2.1" ] || { echo "DECANT_PYTHON has Python and pip $got, want 3.12.0 26.2.1" >&2; exit 1; }
	PIPW=${E2E_PIP:-$E2E_DIR/pip}
	rm -rf "${PIPW:?}"
	mkdir -p "$PIPW/home"
	PIPW=$(cd "$PIPW" && pwd)
	OUT=${OUT:-$(mktemp -d "${TMPDIR:-/tmp}/slice-e2e.XXXXXX")}
	fails=0
}
pipin() {
	local a=$1 index=http://$E2E_GW/$PREPO/simple/
	shift
	[ "$a" = no-token ] || index=http://__token__:$(token "$a")@$E2E_GW/$PREPO/simple/
	echo "\$ pip $* # token of $a"
	rm -rf "${PIPW:?}/run"
	mkdir -p "$PIPW/run"
	status=0
	(cd "$PIPW/run" && HOME=$PIPW/home PIP_CONFIG_FILE=/dev/null PIP_INDEX_URL=$index PIP_NO_CACHE_DIR=1 \
		PIP_NO_INPUT=1 PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_KEYRING_PROVIDER=disabled E2E_GW=$E2E_GW \
		"$DECANT_PYTHON" -I -m pip "$@") > "$OUT/pip.out" 2> "$OUT/pip.err" || status=$?
	if [ "$(wc -l < "$OUT/pip.out")" -le 40 ]; then cat "$OUT/pip.out"; else echo "($(wc -l < "$OUT/pip.out" | tr -d ' ') lines of output)"; fi
	if [ "$(wc -l < "$OUT/pip.err")" -le 40 ]; then cat "$OUT/pip.err"; else
		head -3 "$OUT/pip.err"
		echo "($(wc -l < "$OUT/pip.err" | tr -d ' ') lines of errors, a traceback; the last two:)"
		tail -2 "$OUT/pip.err"
	fi
	[ "$status" = 0 ] || echo "(pip exited $status)"
}
fresh_venv() {
	rm -rf "${1:?}"
	"$DECANT_PYTHON" -I -m venv --without-pip "$1"
	(cd "$1" && pwd)
}
pget() {
	echo "\$ curl -u __token__:<token of $1> $GW/$PREPO/$2"
	code=$(curl -s -o "$OUT/body" -D "$OUT/headers" -w '%{http_code}' -u "__token__:$(token "$1")" "$GW/$PREPO/$2")
	rid=$(grep -i '^x-request-id:' "$OUT/headers" | tr -d '\r' | cut -d' ' -f2)
	location=$( (grep -i '^location:' "$OUT/headers" || true) | tr -d '\r' | cut -d' ' -f2)
	size=$(wc -c < "$OUT/body" | tr -d ' ')
	echo "HTTP $code, X-Request-Id $rid, ${location:+Location $location, }$size body bytes"
	if [ "$size" -lt 1024 ] && ! zipped; then cat "$OUT/body"; fi
}
zipped() { LC_ALL=C grep -q $'PK\x03\x04' "$OUT/body"; }
simple_sha256() {
	curl -sSf -H 'Accept: application/vnd.pypi.simple.v1+json' "https://pypi.org/simple/$1/" |
		jq -r --arg f "$2" '.files[] | select(.filename == $f) | .hashes.sha256'
}
pip_two_consumers() {
	rule '{"target":{"ecosystem":"pypi","name":{"kind":"exact","value":"six"},"versions":{"exact":["1.16.0"]}},"scope":{"kind":"everyone"},"action":"block","reason":"scenario D"}'
	rule '{"target":{"ecosystem":"pypi","name":{"kind":"exact","value":"six"},"versions":{"exact":["1.16.0"]}},"scope":{"kind":"consumer","id":"ci-b"},"action":"allow","reason":"scenario D: ci-b may use 1.16.0"}'
	pipin ci-a index versions six
	check "ci-a does not see 1.16.0" "$(grep -c '1\.16\.0' "$OUT/pip.out")" 0
	pipin ci-b index versions six
	check "ci-b sees 1.16.0" "$(grep -cE 'Available versions:.* 1\.16\.0(,|$)' "$OUT/pip.out")" 1
	echo "\$ sqlite3 decant.db \"select repo, replace(ref, char(10), ' | '), gen from cache_metadata where repo = '$PREPO'\""
	db "select repo, replace(ref, char(10), ' | '), gen from cache_metadata where repo = '$PREPO'"
	check "cache_metadata rows for simple/six/" "$(db "select count(*) from cache_metadata where repo = '$PREPO' and ref like 'simple/six/' || char(10) || '%'")" 1
	check "cache_metadata rows for pypi/six/json" "$(db "select count(*) from cache_metadata where repo = '$PREPO' and ref = 'pypi/six/json'")" 1
	check "no other cache_metadata rows" "$(db "select count(*) from cache_metadata where repo = '$PREPO'")" 2
	pget ci-a files/six/six-1.16.0-py2.py3-none-any.whl
	check "token A's direct request is refused" "$code $location" "302 ?decant-refused=rule_block-$rid"
	check "the refusal names ci-a" "$(db "select kind || ' ' || consumer_id from audit_event where request_id = '$rid'")" "artifact_refused ci-a"
	pget ci-b files/six/six-1.16.0-py2.py3-none-any.whl
	check "token B's direct request" "$code" 200
	check "sha256 matches the Simple page" "$(shasum -a 256 "$OUT/body" | cut -d' ' -f1)" "$(simple_sha256 six six-1.16.0-py2.py3-none-any.whl)"
}

# maven_setup prepares mvn runs: mvn 3.10.2 works in MVNW (E2E_MVN, default $E2E_DIR/maven), where
# settings-direct.xml names no mirror and so reads Maven Central. Every local repository lives
# under MVNW, never in ~/.m2.
maven_setup() {
	local got
	got=$(mvn -v 2>/dev/null | sed -n '1s/^Apache Maven \([^ ]*\).*/\1/p;3s/^Java version: \([^,]*\),.*/\1/p' | paste -sd' ' -)
	[ "$got" = "3.10.2 27.0.1.1" ] || { echo "mvn and Java are $got, want 3.10.2 27.0.1.1" >&2; exit 1; }
	MVNW=${E2E_MVN:-$E2E_DIR/maven}
	rm -rf "${MVNW:?}"
	mkdir -p "$MVNW"
	MVNW=$(cd "$MVNW" && pwd)
	OUT=${OUT:-$(mktemp -d "${TMPDIR:-/tmp}/slice-e2e.XXXXXX")}
	fails=0
	echo '<settings/>' > "$MVNW/settings-direct.xml"
}
# maven_settings [ACCOUNT...] writes settings-<account>.xml for each ACCOUNT, by default ci-a and
# ci-b: one mirror for every repository, decant's maven-central, and the token in
# $E2E_DIR/token-<account> as the password that mvn sends after a challenge, with the account as
# the username. Secrets never print.
maven_settings() {
	local a
	[ $# -gt 0 ] || set -- ci-a ci-b
	for a in "$@"; do
		(umask 077 && printf '<settings>\n  <mirrors><mirror><id>decant</id><mirrorOf>*</mirrorOf><url>%s/%s/</url></mirror></mirrors>\n  <servers><server><id>decant</id><username>%s</username><password>%s</password></server></servers>\n</settings>\n' \
			"$GW" "$MREPO" "$a" "$(token "$a")" > "$MVNW/settings-$a.xml")
	done
}
# mvn_project DIR GROUP:ARTIFACT:VERSION... writes DIR/pom.xml for a jar project that depends
# on each artifact, and prints DIR.
mvn_project() {
	local dir=$1 dep g a v
	shift
	rm -rf "${dir:?}"
	mkdir -p "$dir"
	{
		printf '<project xmlns="http://maven.apache.org/POM/4.0.0">\n  <modelVersion>4.0.0</modelVersion>\n'
		printf '  <groupId>decant.e2e</groupId><artifactId>%s</artifactId><version>1</version>\n' "$(basename "$dir")"
		printf '  <properties><maven.compiler.release>17</maven.compiler.release><project.build.sourceEncoding>UTF-8</project.build.sourceEncoding></properties>\n'
		printf '  <dependencies>\n'
		for dep in "$@"; do
			IFS=: read -r g a v <<<"$dep"
			printf '    <dependency><groupId>%s</groupId><artifactId>%s</artifactId><version>%s</version></dependency>\n' "$g" "$a" "$v"
		done
		printf '  </dependencies>\n</project>\n'
	} > "$dir/pom.xml"
	echo "$dir"
}
# mvnin ACCOUNT REPOSITORY DIR ARGS... runs mvn in DIR with ACCOUNT's settings (or direct) and
# the local repository REPOSITORY, prints the command and its output, and keeps the output in
# $OUT/mvn.out and the exit status in status. Long output prints its error and warning lines.
mvnin() {
	local a=$1 repo=$2 dir=$3
	shift 3
	echo "\$ mvn $* # settings of $a, local repository ${repo#"$MVNW"/}"
	status=0
	(cd "$dir" && mvn -B -ntp -s "$MVNW/settings-$a.xml" -Dmaven.repo.local="$repo" "$@") > "$OUT/mvn.out" 2>&1 || status=$?
	if [ "$(wc -l < "$OUT/mvn.out")" -le 40 ]; then cat "$OUT/mvn.out"; else
		echo "($(wc -l < "$OUT/mvn.out" | tr -d ' ') lines of output; the error, warning and result lines:)"
		grep -E "^\[(ERROR|WARNING)\]|BUILD (SUCCESS|FAILURE)|^\[INFO\]    [^ ]+:[^ ]+:[^ ]+:" "$OUT/mvn.out" |
			grep -v '^\[ERROR\] *$' | head -40
	fi
	[ "$status" = 0 ] || echo "(mvn exited $status)"
}

# nuget_setup prepares dotnet runs: dotnet SDK 11.0.100 works in NUGW (E2E_DOTNET, default
# $E2E_DIR/nuget), where nuget-direct.config reads nuget.org. Every package folder, HTTP cache,
# plugin cache, scratch and temporary folder and the dotnet home live under NUGW, never in
# ~/.nuget or ~/.local/share/NuGet.
nuget_setup() {
	local got
	got=$(DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 dotnet --version 2>/dev/null)
	[ "$got" = 11.0.100 ] || { echo "the dotnet SDK is $got, want 11.0.100" >&2; exit 1; }
	NUGW=${E2E_DOTNET:-$E2E_DIR/nuget}
	rm -rf "${NUGW:?}"
	mkdir -p "$NUGW/home"
	NUGW=$(cd "$NUGW" && pwd)
	OUT=${OUT:-$(mktemp -d "${TMPDIR:-/tmp}/slice-e2e.XXXXXX")}
	fails=0
	nuget_config direct https://api.nuget.org/v3/index.json
}
# nuget_config NAME SOURCE [ACCOUNT] writes nuget-NAME.config: one package source, SOURCE, and no
# other audit source, so dotnet reads vulnerability data from SOURCE too. The source is named
# nuget.org when it is nuget.org's, and decant otherwise. With ACCOUNT, the account's token is the
# password dotnet sends after a challenge. Secrets never print.
nuget_config() {
	local key=decant creds=""
	[ "$2" != https://api.nuget.org/v3/index.json ] || key=nuget.org
	if [ -n "${3:-}" ]; then
		creds=$(printf '  <packageSourceCredentials>\n    <decant>\n      <add key="Username" value="%s" />\n      <add key="ClearTextPassword" value="%s" />\n    </decant>\n  </packageSourceCredentials>\n' "$3" "$(token "$3")")
	fi
	(umask 077 && printf '<configuration>\n  <packageSources>\n    <clear />\n    <add key="%s" value="%s" allowInsecureConnections="true" />\n  </packageSources>\n%s\n  <auditSources>\n    <clear />\n  </auditSources>\n</configuration>\n' \
		"$key" "$2" "$creds" > "$NUGW/nuget-$1.config")
}
# nuget_settings [ACCOUNT...] writes nuget-<account>.config for decant's nuget-public for each
# ACCOUNT, by default ci-a and ci-b.
nuget_settings() {
	local a
	[ $# -gt 0 ] || set -- ci-a ci-b
	for a in "$@"; do nuget_config "$a" "$GW/$NREPO/v3/index.json" "$a"; done
}
# nuget_project DIR ID:VERSION... writes DIR/<DIR's name>.csproj for a net11.0 project that
# references each package, and prints DIR. VERSION is any NuGet version range.
nuget_project() {
	local dir=$1 ref id v
	shift
	rm -rf "${dir:?}"
	mkdir -p "$dir"
	{
		printf '<Project Sdk="Microsoft.NET.Sdk">\n  <PropertyGroup><TargetFramework>net11.0</TargetFramework></PropertyGroup>\n  <ItemGroup>\n'
		for ref in "$@"; do
			IFS=: read -r id v <<<"$ref"
			printf '    <PackageReference Include="%s" Version="%s" />\n' "$id" "$v"
		done
		printf '  </ItemGroup>\n</Project>\n'
	} > "$dir/$(basename "$dir").csproj"
	echo "$dir"
}
# dotnetin CONFIG DIR ARGS... runs dotnet restore in DIR with nuget-CONFIG.config, an empty
# package folder and HTTP cache of its own under NUGW/runs, and --no-http-cache. It prints the
# command and its output, and keeps the output in $OUT/dotnet.out, the exit status in status and
# the package folder in packages.
dotnetin() {
	local config=$1 dir=$2 run
	shift 2
	run=$NUGW/runs/$(basename "$dir")-$config
	rm -rf "${run:?}"
	mkdir -p "$run/tmp"
	packages=$run/packages
	echo "\$ dotnet restore --no-http-cache $* # nuget-$config.config, package folder ${packages#"$NUGW"/}"
	status=0
	(cd "$dir" && env HOME="$NUGW/home" DOTNET_CLI_HOME="$NUGW/home" TMPDIR="$run/tmp" NUGET_PACKAGES="$packages" \
		NUGET_HTTP_CACHE_PATH="$run/http-cache" NUGET_PLUGINS_CACHE_PATH="$run/plugins-cache" NUGET_SCRATCH="$run/scratch" \
		DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1 MSBUILDDISABLENODEREUSE=1 \
		dotnet restore --disable-build-servers --no-http-cache --configfile "$NUGW/nuget-$config.config" "$@") > "$OUT/dotnet.out" 2>&1 || status=$?
	if [ "$(wc -l < "$OUT/dotnet.out")" -le 40 ]; then cat "$OUT/dotnet.out"; else
		echo "($(wc -l < "$OUT/dotnet.out" | tr -d ' ') lines of output; the error and warning lines:)"
		grep -E ' (error|warning) ' "$OUT/dotnet.out" | head -40
	fi
	[ "$status" = 0 ] || echo "(dotnet exited $status)"
}
# restored DIR ID prints the version of package ID that DIR's last restore resolved.
restored() {
	jq -r --arg id "$(tr '[:upper:]' '[:lower:]' <<<"$2")/" '.libraries | keys[] | select(ascii_downcase | startswith($id)) | split("/")[1]' \
		"$1/obj/project.assets.json" 2>/dev/null | head -1
}
