# SPDX-License-Identifier: AGPL-3.0-or-later
# shellcheck shell=bash
# dex.sh is sourced by the scripts that need an OpenID Connect provider. It runs Dex in a
# container per provider, and a script that sources it calls dex_stop_all from its EXIT trap, so
# no container outlives the script.
#
#	dex_start NAME PORT REDIRECT_URI USER[:GROUP,...]...
#	dex_sign_in NAME USER START_URL JAR
#	dex_provider NAME [JSON]
#	dex_stop NAME
#	dex_stop_all
#
# dex_start runs the container decant-e2e-dex-NAME, published on 127.0.0.1:PORT, whose issuer is
# http://127.0.0.1:PORT/dex. It has one client, decant, that may redirect to REDIRECT_URI, and one
# user per USER, with the email USER@example.com and the groups that follow the colon. The client
# secret and each password are made at run time, and only their files hold them:
# $E2E_DIR/dex-NAME/client-secret and $E2E_DIR/dex-NAME/password-USER. A container of the same
# name that an earlier run left behind is removed first.
#
# dex_sign_in signs USER in through NAME's login form with curl and the cookie jar JAR. START_URL
# is the relying party's sign-in URL, which redirects to Dex. It prints what the relying party's
# callback answers, and returns curl's status.
#
# dex_provider prints NAME's entry for decant's oidc_providers, as serve.sh -providers takes it:
# the id NAME, the container's issuer, the client decant, the scopes profile, email and groups,
# the username from the claim name, which Dex's password database fills, and groups from groups.
# Its client_secret_env is DECANT_<NAME>_CLIENT_SECRET, which serve.sh fills from the client
# secret's file. JSON adds or replaces fields, such as '{"default_role": "developer"}'.
# shellcheck source=scripts/slice-e2e/lib.sh disable=SC1091
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
DEX_IMAGE=ghcr.io/dexidp/dex:v2.46.1
DEX_STARTED=()

dex_start() {
	local name=$1 port=$2 redirect=$3 c=decant-e2e-dex-$1 dir=$E2E_DIR/dex-$1 spec user groups hash
	shift 3
	if ! docker image inspect "$DEX_IMAGE" >/dev/null 2>&1; then
		# The image is public. An empty docker configuration keeps a credential helper that is
		# named there but not installed from failing the pull.
		local cfg host
		cfg=$(mktemp -d)
		host=$(docker context inspect --format '{{.Endpoints.docker.Host}}')
		echo '{}' >"$cfg/config.json"
		DOCKER_CONFIG=$cfg DOCKER_HOST=$host docker pull -q "$DEX_IMAGE" >/dev/null
		rm -rf "$cfg"
	fi
	docker rm -f "$c" >/dev/null 2>&1 || true
	rm -rf "$dir"
	mkdir -m 700 "$dir"
	(umask 077 && openssl rand -hex 24 | tr -d '\n' >"$dir/client-secret")
	{
		printf 'issuer: http://127.0.0.1:%s/dex\nstorage:\n  type: memory\nweb:\n  http: 0.0.0.0:5556\n' "$port"
		printf 'oauth2:\n  skipApprovalScreen: true\nenablePasswordDB: true\n'
		printf 'staticClients:\n  - id: decant\n    name: decant\n    secret: %s\n    redirectURIs: [%s]\n' \
			"$(cat "$dir/client-secret")" "$(jq -n --arg u "$redirect" '$u')"
		printf 'staticPasswords:\n'
		for spec in "$@"; do
			user=${spec%%:*} groups=""
			[ "$user" = "$spec" ] || groups=${spec#*:}
			groups=$(jq -nc --arg g "$groups" '$g | split(",") | map(select(. != ""))')
			(umask 077 && openssl rand -hex 16 | tr -d '\n' >"$dir/password-$user")
			hash=$(htpasswd -niBC 10 "" <"$dir/password-$user" | tr -d ':\n')
			printf '  - email: %s@example.com\n    username: %s\n    userID: %s\n    hash: "%s"\n    groups: %s\n' \
				"$user" "$user" "$(uuidgen | tr '[:upper:]' '[:lower:]')" "$hash" "$groups"
		done
	} >"$dir/config.yaml"
	chmod 644 "$dir/config.yaml" # Dex runs as its own user, and docker cp keeps the mode
	docker create --name "$c" --label decant-e2e=dex -p "127.0.0.1:$port:5556" "$DEX_IMAGE" \
		dex serve /etc/dex/decant.yaml >/dev/null
	DEX_STARTED+=("$name")
	docker cp -q "$dir/config.yaml" "$c:/etc/dex/decant.yaml"
	docker start "$c" >/dev/null
	echo "http://127.0.0.1:$port/dex" >"$dir/issuer"
	for _ in $(seq 100); do
		curl -sf "http://127.0.0.1:$port/dex/.well-known/openid-configuration" >/dev/null && return 0
		sleep 0.1
	done
	echo "dex $name did not answer on 127.0.0.1:$port" >&2
	docker logs "$c" >&2
	return 1
}

dex_sign_in() {
	local dir=$E2E_DIR/dex-$1 user=$2 start=$3 jar=$4 form
	form=$(curl -sS -c "$jar" -b "$jar" -L -o /dev/null -w '%{url_effective}' "$start")
	curl -sS -c "$jar" -b "$jar" -L --data-urlencode "login=$user@example.com" \
		--data-urlencode "password@$dir/password-$user" "$form"
}

dex_provider() {
	local extra=${2:-}
	[ -n "$extra" ] || extra='{}'
	jq -nc --arg id "$1" --rawfile issuer "$E2E_DIR/dex-$1/issuer" --argjson extra "$extra" '{id: $id,
		issuer: ($issuer | rtrimstr("\n")), client_id: "decant", client_secret_env: "DECANT_\($id | ascii_upcase)_CLIENT_SECRET",
		scopes: ["profile", "email", "groups"], username_claim: "name", groups_claim: "groups"} + $extra'
}

dex_stop() { docker rm -f "decant-e2e-dex-$1" >/dev/null 2>&1 || true; }

dex_stop_all() {
	local name
	for name in ${DEX_STARTED[@]+"${DEX_STARTED[@]}"}; do
		dex_stop "$name"
	done
	DEX_STARTED=()
}
