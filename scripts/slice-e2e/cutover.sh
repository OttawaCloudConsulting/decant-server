#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
set -euo pipefail
set +x
umask 077
client=${1:-}
pkg=trial
feed=
case $client in
npm) eco=npm; feed=npm ;;
pip) eco=pypi; feed=PyPI ;;
maven) eco=maven; feed=Maven; pkg=test:trial ;;
dotnet) eco=nuget; feed=NuGet ;;
go) eco=go; feed=Go; pkg=example.com/trial ;;
rubygems) eco=rubygems; feed=RubyGems ;;
cargo) eco=cargo; feed=crates.io ;;
composer) eco=composer; feed=Packagist; pkg=example/trial ;;
docker) eco=oci; pkg=team/trial ;;
helm) eco=helm; pkg=team/trial ;;
*) echo 'usage: cutover.sh npm|pip|maven|dotnet|go|rubygems|cargo|composer|docker|helm' >&2; exit 2 ;;
esac
work=$(mktemp -d /tmp/decant-cutover.XXXXXXXX)
export E2E_DIR=$work
E2E_GW=127.0.0.1:19000
E2E_API=127.0.0.1:19001
E2E_DEBUG=127.0.0.1:19002
edge=https://127.0.0.1:19003
previous=https://127.0.0.1:19004
mirror=127.0.0.1:19005
# shellcheck source=scripts/slice-e2e/lib.sh disable=SC1091
source "$(dirname "$0")/lib.sh"
pids=()
cleanup() {
	for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
	wait || true
	chmod -R u+w "$work" 2>/dev/null || true
	rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 130' INT TERM
cert=$work/cert.pem
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=127.0.0.1 -addext subjectAltName=IP:127.0.0.1 \
	-keyout "$work/key.pem" -out "$cert" 2>"$work/openssl.log"
go build -o "$work/decant" ./cmd/decant
if [ -n "$feed" ]; then
	go build -o "$work/osv-mirror" ./scripts/osv-mirror
	"$work/osv-mirror" build -fixtures-only -ecosystem "$feed" -out "$work/mirror" > "$work/build.log"
	"$work/osv-mirror" serve -dir "$work/mirror" -addr "$mirror" > "$work/mirror.log" 2>&1 &
	pids+=("$!")
else
	mkdir "$work/trivy"
	cp -R "${TRIVY_CACHE_DIR:-$HOME/.cache/trivy}/db" "$work/trivy/"
fi
fixture=$PWD/scripts/slice-e2e/cutover-fixture.py
COMPOSER_BIN=${COMPOSER_BIN:-$(command -v composer || echo "$HOME/.local/bin/composer")}
cd "$work"
if [ -d "$HOME/.cargo/bin" ]; then export PATH="$HOME/.cargo/bin:$PATH"; fi
RUSTUP_HOME=${RUSTUP_HOME:-$HOME/.rustup}
export HOME=$work DOCKER_CONFIG=$work/docker NO_PROXY=127.0.0.1
unset DOCKER_HOST DOCKER_CONTEXT DOCKER_CERT_PATH DOCKER_TLS_VERIFY CURL_HOME XDG_CONFIG_HOME
python3 -I "$fixture" "$client" "$previous" "$edge" "$E2E_GW" >requests &
pids+=("$!")
for _ in {1..100}; do grep -q ready requests && break; sleep 0.1; done
grep -q ready requests

jq -n --arg gw "$E2E_GW" --arg api "$E2E_API" --arg debug "$E2E_DEBUG" --arg mirror "http://$mirror" \
	--arg eco "$eco" --arg url "$edge" --arg up "$previous" '
	{listen:{gateway:$gw,api:$api,debug:$debug}, gateway_url:$url, trusted_proxies:["127.0.0.2/32"],
	 database:"decant.db", blob_dir:"blobs", trivy_cache_dir:"trivy", osv:{base_url:$mirror},
	 repositories:[{id:"pilot",ecosystem:$eco,upstream:$up} +
	   (if $eco=="pypi" or $eco=="composer" then {artifact_origins:{($up+"/files/"):($up+"/files/")}}
	    elif $eco=="cargo" then {artifact_origins:{($up+"/files/crates/"):($up+"/files/crates/")}}
	    else {} end),
	   {id:"other",ecosystem:$eco,upstream:$up}]}' > config.json
bootstrap=$(openssl rand -hex 32)
SSL_CERT_FILE=$cert DECANT_BOOTSTRAP_TOKEN=$bootstrap ./decant serve -config config.json 2>serve.log &
pids+=("$!")
for _ in {1..100}; do grep -q 'decant serving' serve.log && break; sleep 0.1; done
grep -q 'decant serving' serve.log
admin=$(jq -n --arg password "$(openssl rand -hex 32)" '{name:"operator",password:$password}')
jq --arg token "$bootstrap" '.token=$token' <<<"$admin" | curl -fsS -d @- "$API/bootstrap" >/dev/null
curl -fsS -H "X-Forwarded-For: 192.0.2.7" -c cookies -d "$admin" "$API/sign-in" >/dev/null
curl -fsS -b cookies -d '{"purpose":"api"}' "$API/me/tokens" | jq -er .secret >admin-token
api POST /service-accounts -d '{"name":"runner"}' >/dev/null
api POST /service-accounts/runner/tokens -d '{"repositories":["pilot"]}' | jq -er .secret >token-runner
test "$(db "select source from audit_event where kind='sign_in'")" = 127.0.0.1
if [ -n "$feed" ]; then
	for _ in {1..100}; do
		vars | jq -e --arg e "$eco" '.findings_osv_sync_cycles[$e] > 0' >/dev/null && break
		sleep 0.1
	done
	vars | jq -e --arg e "$eco" '.findings_osv_sync_cycles[$e] > 0' >/dev/null
fi
allowed=1.0.0
blocked=2.0.0
if [ "$client" = go ]; then
	allowed=v1.0.0
	blocked=v1.1.0
fi
version() {
	if [ "$client" = docker ]; then cat "$1.digest"; else echo "$1"; fi
}
rule_id=$(jq -n --arg eco "$eco" --arg pkg "$pkg" --arg v "$(version "$blocked")" '
	{target:{ecosystem:$eco,repository:"pilot",name:{kind:"exact",value:$pkg},versions:{exact:[$v]}},
	 scope:{kind:"consumer",id:"runner"},action:"block",reason:"cutover rehearsal"}' |
	api POST /rules -d @- | jq -er .id)
api GET /settings >settings
report_only() {
	jq --argjson on "$1" '.report_only.pilot=$on' settings | api PUT /settings -d @- >/dev/null
	diff <(jq -S 'del(.report_only.pilot)' settings) <(api GET /settings | jq -S 'del(.report_only.pilot)')
}

profile() {
	local dir=$1 base=$2 secret=${3:-} auth=
	mkdir "$dir" || return 1
	echo "$base" >"$dir/route"
	case $client in
	npm)
		printf 'registry=%s/\ncafile=%s\n' "$base" "$cert" >"$dir/npmrc"
		if [ -n "$secret" ]; then printf '//%s/:_authToken=%s\n' "${base#*://}" "$secret" >>"$dir/npmrc"; fi ;;
	pip)
		if [ -n "$secret" ]; then base="https://runner:$secret@${base#https://}"; fi
		printf '[global]\nindex-url = %s/simple/\ncert = %s\n' "$base" "$cert" >"$dir/pip.conf" ;;
	maven)
		if [ -n "$secret" ]; then auth="<servers><server><id>pilot</id><username>runner</username><password>$secret</password></server></servers>"; fi
		printf '<settings><mirrors><mirror><id>pilot</id><mirrorOf>*</mirrorOf><url>%s/</url></mirror></mirrors>%s</settings>\n' \
			"$base" "$auth" >"$dir/settings.xml" ;;
	dotnet)
		NUGW=$dir nuget_config pilot "$base/v3/index.json" "${secret:+runner}" ;;
	go)
		if [ -n "$secret" ]; then
			printf 'machine %s login runner password %s\n' "${edge#*://}" "$secret" >"$dir/netrc"
			chmod 600 "$dir/netrc"
		fi ;;
	rubygems)
		printf -- '---\nBUNDLE_MIRROR__HTTPS://RUBYGEMS__ORG/: "%s/"\n' "$base" >"$dir/config"
		if [ -n "$secret" ]; then
			local key
			key=$(printf '%s/' "$base" | tr '[:lower:]' '[:upper:]' | sed 's/\./__/g')
			printf 'BUNDLE_%s: "runner:%s"\n' "$key" "$secret" >>"$dir/config"
		fi ;;
	cargo)
		if [ -n "$secret" ]; then
			printf '[http]\ncainfo = "%s"\n\n[source.crates-io]\nreplace-with = "pilot"\n\n[registries.pilot]\nindex = "sparse+%s/"\ncredential-provider = "cargo:token"\n' \
				"$cert" "$base" >"$dir/cargo-config.toml"
			printf '%s' "$secret" >"$dir/cargo-token"
			chmod 600 "$dir/cargo-token"
		else
			printf '[http]\ncainfo = "%s"\n\n[source.crates-io]\nreplace-with = "pilot"\n\n[source.pilot]\nregistry = "sparse+%s/"\n' \
				"$cert" "$base" >"$dir/cargo-config.toml"
		fi ;;
	composer)
		if [ -n "$secret" ]; then
			jq -n --arg host "${edge#*://}" --arg secret "$secret" \
				'{"http-basic":{($host):{username:"runner",password:$secret}}}' >"$dir/auth.json"
			chmod 600 "$dir/auth.json"
		fi ;;
	docker|helm)
		if [ -n "$secret" ]; then
			auth=$(printf 'runner:%s' "$secret" | base64 -w0)
			printf '{"auths":{"%s":{"auth":"%s"}}}\n' "${edge#*://}" "$auth" >"$dir/config.json"
		else echo '{}' >"$dir/config.json"; fi ;;
	esac
}
profile "$work/original" "$previous"
echo 'other repository' >unrelated
sha256sum original/* unrelated >before
if profile "$work/original" "$edge/pilot" invalid 2>/dev/null; then exit 1; fi
with_override() (
	trap 'exit 130' INT TERM
	profile "$work/override" "$edge/pilot" "$(token runner)" || exit 1
	trap 'rm -rf "$work/override"' EXIT
	"$@"
)
interrupt() { kill -TERM "$BASHPID"; }
rc=0
with_override interrupt || rc=$?
test "$rc" = 130
test ! -e override
sha256sum -c --quiet before
echo "$client isolation, occupied profile and interruption OK"

mvn_image=maven:3.9-eclipse-temurin-21-alpine
if [ "$client" = maven ]; then
	mkdir trust
	cp "$cert" trust/
	docker run --rm --pull=never --user "$(id -u):$(id -g)" -v "$work/trust:/trust" --entrypoint keytool "$mvn_image" \
		-importcert -noprompt -file /trust/cert.pem -keystore /trust/store -storepass changeit >keytool.log 2>&1
fi

client_read() (
	local dir=$1 v=$2 base image
	base=$(cat "$dir/route")
	cd "$run"
	local -a clean=(env -i PATH="$PATH" HOME="$run" TMPDIR="$run" SSL_CERT_FILE="$cert")
	case $client in
	npm)
		echo '{"private":true}' >package.json
		"${clean[@]}" NPM_CONFIG_USERCONFIG="$dir/npmrc" NPM_CONFIG_GLOBALCONFIG=/dev/null \
			npm install --cache "$run/cache" --no-audit --no-fund --ignore-scripts --fetch-retries=0 --no-update-notifier "trial@$v" ;;
	pip)
		"${clean[@]}" PIP_CONFIG_FILE="$dir/pip.conf" "${DECANT_PYTHON:-python3}" -I -m pip install \
			--no-deps --no-cache-dir --disable-pip-version-check --no-input --target "$run/site" "trial==$v" ;;
	maven)
		cat >pom.xml <<XML
<project><modelVersion>4.0.0</modelVersion><groupId>test</groupId><artifactId>demo</artifactId><version>1</version>
<dependencyManagement><dependencies><dependency><groupId>test</groupId><artifactId>trial</artifactId><version>$v</version>
<type>pom</type><scope>import</scope></dependency></dependencies></dependencyManagement></project>
XML
		docker run --rm --pull=never --user "$(id -u):$(id -g)" --network=host -v "$run:/work" -w /work \
			-v "$dir:/settings:ro" -v "$work/trust:/trust:ro" -e MAVEN_CONFIG=/work/config \
			-e 'MAVEN_OPTS=-Duser.home=/work -Djavax.net.ssl.trustStore=/trust/store -Djavax.net.ssl.trustStorePassword=changeit' \
			--entrypoint mvn "$mvn_image" -s /settings/settings.xml -B -ntp -Dmaven.repo.local=/work/repo validate ;;
	dotnet)
		nuget_project "$run/project" "trial:[$v]" >/dev/null
		"${clean[@]}" DOTNET_CLI_TELEMETRY_OPTOUT=1 NUGET_PACKAGES="$run/packages" \
			dotnet restore project --disable-build-servers --no-http-cache --configfile "$dir/nuget-pilot.config" -p:NuGetAudit=false ;;
	go)
		if [ -f "$dir/netrc" ]; then
			cp "$dir/netrc" "$run/.netrc"
			chmod 600 "$run/.netrc"
		fi
		"${clean[@]}" GOPROXY="$base" GOSUMDB=off GOMODCACHE="$run/gomodcache" GOCACHE="$run/gocache" \
			go mod download "example.com/trial@$v" ;;
	rubygems)
		printf 'source "https://rubygems.org"\ngem "trial", "= %s"\n' "$v" >Gemfile
		mkdir -p "$run/bundle-cfg"
		cp "$dir/config" "$run/bundle-cfg/config"
		"${clean[@]}" BUNDLE_APP_CONFIG="$run/bundle-cfg" BUNDLE_USER_CACHE="$run/cache" \
			BUNDLE_USER_CONFIG=/dev/null BUNDLE_USER_PLUGIN="$run/plugin" \
			BUNDLE_PATH="$run/vendor/bundle" BUNDLE_DISABLE_SHARED_GEMS=true \
			BUNDLE_RETRY=0 \
			bundle install --gemfile "$run/Gemfile" ;;
	cargo)
		mkdir -p "$run/project/src"
		printf '[package]\nname = "demo"\nversion = "0.1.0"\nedition = "2021"\n\n[dependencies]\ntrial = "=%s"\n' "$v" >"$run/project/Cargo.toml"
		printf 'pub fn demo() -> &'\''static str { trial::VERSION }\n' >"$run/project/src/lib.rs"
		local -a cargo_env=(CARGO_HOME="$run/cargo-home" RUSTUP_HOME="$RUSTUP_HOME")
		if [ -f "$dir/cargo-token" ]; then
			cargo_env+=(CARGO_REGISTRIES_PILOT_TOKEN="$(cat "$dir/cargo-token")")
		fi
		"${clean[@]}" "${cargo_env[@]}" cargo fetch --manifest-path "$run/project/Cargo.toml" --config "$dir/cargo-config.toml" ;;
	composer)
		mkdir -p "$run/composer-home" "$run/composer-cache"
		if [ -f "$dir/auth.json" ]; then
			cp "$dir/auth.json" "$run/composer-home/auth.json"
			chmod 600 "$run/composer-home/auth.json"
		fi
		jq -n --arg url "$base" --arg v "$v" '{
			repositories: [{"packagist.org": false}, {type: "composer", url: $url}],
			require: {"example/trial": $v},
			config: {policy: false, "notify-on-install": false}
		}' >"$run/composer.json"
		"${clean[@]}" COMPOSER_HOME="$run/composer-home" COMPOSER_CACHE_DIR="$run/composer-cache" \
			COMPOSER_CAFILE="$cert" COMPOSER_POLICY=0 \
			"$COMPOSER_BIN" update --no-interaction --no-plugins --no-scripts --no-audit ;;
	docker)
		image=${base#*://}/team/trial:$v
		if docker image inspect "$image" >/dev/null 2>&1; then exit 2; fi
		trap 'docker image rm "$image" >/dev/null 2>&1 || true' EXIT
		"${clean[@]}" DOCKER_CONFIG="$dir" docker pull "$image" ;;
	helm)
		"${clean[@]}" DOCKER_CONFIG="$dir" helm pull "oci://${base#*://}/team/trial" --version "$v" \
			--registry-config "$dir/config.json" --ca-file "$cert" ;;
	esac
)

verify() {
	local v=$1
	case $client in
	npm) test "$(jq -er .version "$run/node_modules/trial/package.json")" = "$v" ;;
	pip) grep -Fxq "Version: $v" "$run/site/trial-$v.dist-info/METADATA" ;;
	maven) test -s "$run/repo/test/trial/$v/trial-$v.pom" ;;
	dotnet) test "$(restored "$run/project" trial)" = "$v" ;;
	go) test -s "$run/gomodcache/cache/download/example.com/trial/@v/$v.zip" ;;
	rubygems) grep -Fxq "TRIAL_VERSION = \"$v\"" "$run"/vendor/bundle/ruby/*/gems/trial-"$v"/lib/trial.rb ;;
	cargo) find "$run/cargo-home/registry/cache" -name "trial-$v.crate" -size +0c | grep -q . ;;
	composer) test "$(jq -er .version "$run/vendor/example/trial/composer.json")" = "$v" ;;
	docker) grep -Fq "Digest: $(version "$v")" "$run/output" ;;
	helm) cmp "$v.layer" "$run/trial-$v.tgz" ;;
	esac
}

audit_read() {
	local phase=$1 v=$2 expected row code=200 fields=request_id,id,kind,reason,enforced
	case $phase in
	filtered)
		fields=request_id,id,kind
		expected="kind='metadata_filtered' and exists (
		select 1 from json_each(detail,'$.groups') g, json_each(g.value,'$.versions') v
		where v.value='$v' and json_extract(g.value,'$.facts.rule')='$rule_id'
		and json_extract(g.value,'$.facts.enforced')=1 and json_extract(g.value,'$.facts.effect')=3)" ;;
	report) expected="kind='artifact_served' and effect=3 and enforced=0 and rule_id='$rule_id'" ;;
	deny) code=403; expected="kind='artifact_refused' and effect=3 and enforced=1 and rule_id='$rule_id'" ;;
	enforced) expected="kind='artifact_served' and effect=1 and enforced=1 and reason='no_findings'" ;;
	*) expected="kind='artifact_served' and effect=1 and enforced=0" ;;
	esac
	if [ "$phase" != filtered ]; then expected="version='$(version "$v")' and $expected"; fi
	row=$(db "select $fields from audit_event
		where rowid > $mark and consumer_id='runner' and source='127.0.0.1' and repo='pilot'
		and package='$pkg' and $expected order by rowid desc limit 1")
	test -n "$row"
	grep -Fq " $code ${row%%|*}" "$run/requests"
	echo "$client $phase $(version "$v") $row"
}

attempt() {
	local phase=$1 v=$2 dir=$3 start end lines count path rc=0
	echo "$client $phase" >&2
	run=$work/$phase
	mkdir "$run"
	mark=$(db 'select max(rowid) from audit_event')
	lines=$(wc -l <requests)
	start=$(now)
	client_read "$dir" "$v" >"$run/output" 2>&1 || rc=$?
	end=$(now)
	tail -n "+$((lines+1))" requests >"$run/requests"
	count=$(grep -c '^origin ' "$run/requests" || true)
	if [ "$phase" = deny ]; then
		test "$rc" != 0
		case $client in
		npm|pip|dotnet|rubygems|cargo|composer)
			audit_read filtered "$v"
			case $client in
			npm) path=trial/-/trial-$v.tgz ;;
			pip) path=files/trial/trial-$v-py3-none-any.whl ;;
			dotnet) path=v3-flatcontainer/trial/$v/trial.$v.nupkg ;;
			rubygems) path=gems/trial-$v.gem ;;
			cargo) path=crates/trial/$v/download ;;
			composer) path=dist/example/trial/$v/$(printf '%s' "example/trial-$v" | sha1sum | awk '{print $1}').zip ;;
			esac
			if [ "$client" = cargo ]; then
				test "$(curl -sS -L --cacert "$cert" -H "Authorization: $(token runner)" -o /dev/null -w '%{http_code}' "$edge/pilot/$path")" = 403
			else
				test "$(curl -sS -L --cacert "$cert" -u "runner:$(token runner)" -o /dev/null -w '%{http_code}' "$edge/pilot/$path")" = 403
			fi
			tail -n "+$((lines+1))" requests >"$run/requests" ;;
		esac
	else
		test "$rc" = 0
		verify "$v"
		if [ "$client" = docker ]; then
			path="origin GET /v2"
			if [ "$dir" = "$work/override" ]; then path="proxy GET /v2/pilot"; fi
			grep -Fq "$path/team/trial/blobs/sha256:$(sha256sum "$v.layer" | cut -d' ' -f1) " "$run/requests"
		fi
	fi
	test ! -e credential-leak
	if [ "$dir" = "$work/original" ]; then
		test "$count" -gt 0
		if grep -q '^proxy ' "$run/requests"; then exit 1; fi
	else
		audit_read "$phase" "$v"
	fi
	if [ "$v" = "$allowed" ]; then
		awk -v start="$start" -v end="$end" -v tag="$client $phase" -v n="$count" \
			'BEGIN{printf "timing %s %.0f ms %d upstream\n",tag,(end-start)*1000,n}'
	fi
}

trial() {
	report_only true
	attempt cold "$allowed" "$work/override"
	if [ "$client" = docker ]; then
		for _ in {1..120}; do
			api GET /explain -G --data-urlencode repository=pilot --data-urlencode "package=$pkg" \
				--data-urlencode "version=$(version "$allowed")" --data-urlencode account=runner |
				jq -e '.decisions[0].data=="complete"' >/dev/null && break
			sleep 0.5
		done
	fi
	attempt warm "$allowed" "$work/override"
	attempt report "$blocked" "$work/override"
	report_only false
	attempt deny "$blocked" "$work/override"
	attempt enforced "$allowed" "$work/override"
}
# Only release the decision fields and timings. Client output can contain credentials.
publish() {
	local status=0
	grep -Fq -f secrets "$1" || status=$?
	[ "$status" = 1 ] || return 1
	cat "$1"
}
{
	printf '%s\n' "$bootstrap"
	jq -r .password <<<"$admin"
	cat token-runner admin-token
	printf 'runner:%s' "$(token runner)" | base64 -w0
} >secrets
if publish secrets >/dev/null; then exit 1; fi
{
	attempt previous-cold "$allowed" "$work/original"
	attempt previous-warm "$allowed" "$work/original"
	with_override trial
	test ! -e override
	sha256sum -c --quiet before
	attempt rollback "$allowed" "$work/original"
	sha256sum -c --quiet before
	awk '/^origin GET /{print $3, $4}' rollback/requests | sort
	echo "$client PASS"
} >result
publish result
