# SPDX-License-Identifier: AGPL-3.0-or-later
# shellcheck shell=bash
# role-matrix.sh is sourced by people.sh, after dex.sh, and by audit-read.sh. It holds the fifth
# slice's role table, decision 4, extended by the sixth slice's decision 5, written out by hand,
# and checks it against the real routes of a running decant serve, as P41's live box did.
#
#	matrix_people
#	matrix_sign_in NAME
#	role_matrix CALLER...
#
# matrix_people creates, with api(), one local person per role and one with none: p-none,
# p-viewer, p-developer, p-security-analyst, p-policy-admin and p-admin, two with no role that the
# matrix's requests name, signer and spare, and the Developer requester, who asks for the
# exceptions that callers approve, deny and revoke and is never a caller. Each gets a random
# password in $E2E_DIR/pw-NAME, and each p- person and requester signs in.
#
# matrix_sign_in signs NAME in with a new cookie jar, $E2E_DIR/jar-NAME with each : made -, and
# prints the status. A local person signs in with their password, and the status is the sign-in's.
# A name PROVIDER:USER signs in through that provider's Dex with dex_sign_in, and the status is
# that of GET /api/v1/me with the new session.
#
# role_matrix calls every route of the management API as every CALLER and checks each status:
# none (no credential), api (e2e-admin's api token, an Admin), or NAME=ROLE for the session in
# NAME's jar, where ROLE is the person's one role or none. Each line names the route, the caller
# and the status. A caller that the table refuses must get the gate's 403, and a caller with no
# credential the gate's 401, so a status from the route itself does not pass for the gate's.
# GET /api/v1/requests/{id} names a request
# that no event has, so a caller that the gate lets through gets the route's 404. GET
# /api/v1/pulled reads the caller's own view, and POST /api/v1/check checks a one-line lockfile of
# lodash 4.17.21 in npm-public, which every script that sources this file serves. The
# dashboards take no parameter, and answer every role from viewer up. Each caller asks
# for an exception for lodash 4.17.21, which nothing hard-blocks, and reads its own. The dry-run
# proposes MATRIX_BLOCK, which it never writes. Approve and
# deny name a new request of requester's, so a caller never decides their own, and revoke one of
# requester's that e2e-admin approved. After the lines, each caller whom the table lets approve
# and deny asks for an exception of their own, whose approval and denial must each get the
# route's 403, Admins included, outside the count of lines. At the end the matrix revokes every
# exception that it approved, because a reset deletes every rule, and DELETE refuses an
# exception's. The password route answers a person from a provider 400, because their provider
# holds their password. Each callback call costs one of the source's 20 failed sign-ins per 15 minutes. A route in
# internal/api/api.go's permission table that the matrix lacks, or the reverse, fails the first
# check. Secrets never print.

MATRIX_ROUTES=(
	"POST /api/v1/sign-in" "POST /api/v1/bootstrap" "GET /api/v1/auth/{provider}/start" "GET /api/v1/auth/{provider}/callback"
	"GET /api/v1/health" "GET /api/v1/sign-in-options"
	"GET /api/v1/me" "GET /api/v1/me/tokens" "POST /api/v1/me/tokens" "DELETE /api/v1/tokens/{id}" "GET /api/v1/explain" "GET /api/v1/repositories"
	"GET /api/v1/dashboards/blocks" "GET /api/v1/dashboards/fail-open" "GET /api/v1/dashboards/impact" "GET /api/v1/dashboards/exceptions"
	"GET /api/v1/dashboards/cache" "GET /api/v1/dashboards/osv" "GET /api/v1/dashboards/kev"
	"POST /api/v1/audit/export" "GET /api/v1/audit" "GET /api/v1/requests/{id}" "GET /api/v1/pulled" "POST /api/v1/check"
	"POST /api/v1/exceptions" "GET /api/v1/exceptions" "GET /api/v1/exceptions/{id}"
	"POST /api/v1/exceptions/{id}/approve" "POST /api/v1/exceptions/{id}/deny" "POST /api/v1/exceptions/{id}/revoke"
	"GET /api/v1/rules" "GET /api/v1/settings" "GET /api/v1/repositories/{id}/anonymous"
	"POST /api/v1/rules" "DELETE /api/v1/rules/{id}" "PUT /api/v1/settings" "POST /api/v1/rules/dry-run"
	"PUT /api/v1/repositories/{id}/anonymous" "POST /api/v1/service-accounts" "POST /api/v1/service-accounts/{name}/tokens"
	"GET /api/v1/users" "DELETE /api/v1/users/{name}" "POST /api/v1/users" "PATCH /api/v1/users/{name}"
	"GET /api/v1/local-sign-in" "PUT /api/v1/local-sign-in" "GET /api/v1/providers"
	"POST /api/v1/sign-out" "PUT /api/v1/users/{name}/password"
)
MATRIX_BLOCK='{"target":{"ecosystem":"npm","name":{"kind":"exact","value":"lodash"},"versions":{"all":true}},"scope":{"kind":"everyone"},"action":"block"}'
# matrix_exception prints an exception request for a lodash version that no earlier call named. A
# person may hold only one pending request for a version, and the matrix files many for one person.
matrix_exception() {
	printf '{"repository":"npm-public","package":"lodash","versions":["9.%d.%d"],"reason":"role matrix"}\n' "$RANDOM" "$RANDOM"
}
MATRIX_LOCKFILE='{"lockfileVersion":3,"packages":{"node_modules/lodash":{"version":"4.17.21"}}}'

# matrix_row prints the table's row for route $1: open, or yes or no for each of no role,
# viewer, developer, security analyst, policy admin and admin.
matrix_row() {
	case $1 in
	"GET /api/v1/health" | "GET /api/v1/sign-in-options" | "POST /api/v1/sign-in" | "POST /api/v1/bootstrap" | "GET /api/v1/auth/{provider}/"*) echo open ;;
	"GET /api/v1/me" | "POST /api/v1/sign-out" | "PUT /api/v1/users/{name}/password") echo "yes yes yes yes yes yes" ;;
	"GET /api/v1/users") echo "no no no yes no yes" ;;
	"GET /api/v1/dashboards/"*) echo "no yes yes yes yes yes" ;;
	"GET /api/v1/me/tokens" | "POST /api/v1/me/tokens" | "DELETE /api/v1/tokens/{id}" | "GET /api/v1/explain" | "GET /api/v1/repositories" | \
		"POST /api/v1/audit/export" | "GET /api/v1/audit" | "GET /api/v1/requests/{id}" | "POST /api/v1/exceptions" | "GET /api/v1/exceptions" | \
		"GET /api/v1/exceptions/{id}" | "GET /api/v1/pulled" | "POST /api/v1/check") echo "no no yes yes yes yes" ;;
	"GET /api/v1/rules" | "GET /api/v1/settings" | "GET /api/v1/repositories/{id}/anonymous" | \
		"POST /api/v1/exceptions/{id}/"* | "POST /api/v1/rules/dry-run") echo "no no no yes yes yes" ;;
	"POST /api/v1/rules" | "DELETE /api/v1/rules/{id}" | "PUT /api/v1/settings") echo "no no no no yes yes" ;;
	*) echo "no no no no no yes" ;;
	esac
}
matrix_column() {
	case $1 in
	none) echo 0 ;; viewer) echo 1 ;; developer) echo 2 ;; security_analyst) echo 3 ;; policy_admin) echo 4 ;; admin) echo 5 ;;
	*) echo "role-matrix: unknown role $1" >&2; return 1 ;;
	esac
}
# matrix_success prints the status that route $1 answers a caller that it lets through.
matrix_success() {
	case $1 in
	"POST /api/v1/bootstrap") echo 401 ;;
	"GET /api/v1/auth/{provider}/callback" | "GET /api/v1/auth/{provider}/start") echo 302 ;;
	"GET /api/v1/requests/{id}") echo 404 ;;
	"POST /api/v1/sign-out" | "PUT /api/v1/users/{name}/password" | "DELETE /api/v1/tokens/{id}" | "DELETE /api/v1/rules/{id}" | "DELETE /api/v1/users/{name}") echo 204 ;;
	"POST /api/v1/rules" | "POST /api/v1/service-accounts" | "POST /api/v1/service-accounts/{name}/tokens" | "POST /api/v1/users" | "POST /api/v1/me/tokens" | \
		"POST /api/v1/exceptions") echo 201 ;;
	*) echo 200 ;;
	esac
}

matrix_jar() { echo "$E2E_DIR/jar-${1//:/-}"; }
matrix_person() {
	api POST /users -d "{\"name\":\"$1\"}" > /dev/null
	[ -z "${2:-}" ] || api PATCH "/users/$1" -d "{\"roles\":[\"$2\"]}" > /dev/null
	(umask 077 && openssl rand -hex 16 > "$E2E_DIR/pw-$1")
	jq -n --rawfile p "$E2E_DIR/pw-$1" '{password: ($p | rtrimstr("\n"))}' | api PUT "/users/$1/password" -d @-
}
matrix_people() {
	local role name
	matrix_person signer
	matrix_person spare
	matrix_person requester developer
	check "requester signs in" "$(matrix_sign_in requester)" 200
	for role in "" viewer developer security_analyst policy_admin admin; do
		name=p-${role:-none}
		name=${name//_/-}
		matrix_person "$name" "$role"
		check "$name signs in" "$(matrix_sign_in "$name")" 200
	done
}
matrix_sign_in() {
	local jar
	jar=$(matrix_jar "$1")
	rm -f "$jar"
	case $1 in
	*:*)
		dex_sign_in "${1%%:*}" "${1#*:}" "$API/auth/${1%%:*}/start" "$jar" > /dev/null
		curl -s -o /dev/null -w '%{http_code}' -b "$jar" "$API/me" ;;
	*)
		jq -n --arg n "$1" --rawfile p "$E2E_DIR/pw-$1" '{name: $n, password: ($p | rtrimstr("\n"))}' |
			curl -sS -o /dev/null -w '%{http_code}' -c "$jar" -X POST "$API/sign-in" -d @- ;;
	esac
}

# matrix_request prints "METHOD PATH" and, on the next line, the body of a request to route $1
# that a caller whom the route lets through succeeds with. who is the caller's name, and cred
# their curl credential arguments.
matrix_request() {
	local id
	case $1 in
	"POST /api/v1/audit/export") echo "POST /audit/export?since=2026-10-01T00:00:00Z&until=2026-10-02T00:00:00Z" ;;
	"POST /api/v1/sign-in")
		echo "POST /sign-in"
		jq -nc --rawfile p "$E2E_DIR/pw-signer" '{name: "signer", password: ($p | rtrimstr("\n"))}' ;;
	"POST /api/v1/bootstrap")
		echo "POST /bootstrap"
		jq -nc --arg t "$(openssl rand -hex 32)" --arg p "$(openssl rand -hex 16)" '{token: $t, name: "matrix", password: $p}' ;;
	"GET /api/v1/auth/{provider}/start") echo "GET /auth/dex1/start" ;;
	"GET /api/v1/auth/{provider}/callback") echo "GET /auth/dex1/callback?state=matrix&code=matrix" ;;
	"PUT /api/v1/users/{name}/password")
		case $who in
		none | api)
			echo "PUT /users/spare/password"
			jq -nc --arg p "$(openssl rand -hex 16)" '{password: $p}' ;;
		*:*)
			echo "PUT /users/$who/password"
			jq -nc --arg p "$(openssl rand -hex 16)" '{password: $p}' ;;
		*)
			echo "PUT /users/$who/password"
			jq -nc --rawfile p "$E2E_DIR/pw-$who" '($p | rtrimstr("\n")) as $p | {password: $p, current_password: $p}' ;;
		esac ;;
	"POST /api/v1/me/tokens") echo "POST /me/tokens"; echo '{"purpose":"api"}' ;;
	"DELETE /api/v1/tokens/{id}")
		# The caller's own new token when the route lets them make one, and otherwise any ID,
		# because the gate answers before the route reads it.
		id=$(curl -s ${cred[@]+"${cred[@]}"} -X POST "$API/me/tokens" -d '{"purpose":"api"}' | jq -r '.id // empty')
		echo "DELETE /tokens/${id:-$(uuidgen | tr '[:upper:]' '[:lower:]')}" ;;
	"GET /api/v1/repositories") echo "GET /repositories" ;;
	"GET /api/v1/explain") echo "GET /explain?account=ci-a&package=lodash&version=4.17.21&repository=npm-public" ;;
	"GET /api/v1/requests/{id}") echo "GET /requests/no-such-request" ;;
	"POST /api/v1/check") echo "POST /check?format=package-lock&repository=npm-public"; echo "$MATRIX_LOCKFILE" ;;
	"POST /api/v1/exceptions") echo "POST /exceptions"; matrix_exception ;;
	"GET /api/v1/exceptions/{id}")
		# The caller's own new exception when the route lets them ask, and otherwise any ID,
		# because the gate answers before the route reads it.
		id=$(curl -s ${cred[@]+"${cred[@]}"} -X POST "$API/exceptions" -d "$(matrix_exception)" | jq -r '.id // empty')
		echo "GET /exceptions/${id:-$(uuidgen | tr '[:upper:]' '[:lower:]')}" ;;
	"POST /api/v1/exceptions/{id}/approve") echo "POST /exceptions/$(matrix_requested)/approve" ;;
	"POST /api/v1/exceptions/{id}/deny") echo "POST /exceptions/$(matrix_requested)/deny"; echo '{"reason":"role matrix"}' ;;
	"POST /api/v1/exceptions/{id}/revoke")
		id=$(matrix_requested)
		api POST "/exceptions/$id/approve" > /dev/null
		echo "POST /exceptions/$id/revoke" ;;
	"GET /api/v1/repositories/{id}/anonymous") echo "GET /repositories/npm-public/anonymous" ;;
	"PUT /api/v1/repositories/{id}/anonymous") echo "PUT /repositories/npm-public/anonymous"; echo '{"enabled":false}' ;;
	"POST /api/v1/rules") echo "POST /rules"; echo "$MATRIX_BLOCK" ;;
	"POST /api/v1/rules/dry-run") echo "POST /rules/dry-run"; echo "{\"add\":$MATRIX_BLOCK}" ;;
	"DELETE /api/v1/rules/{id}") echo "DELETE /rules/$(api POST /rules -d "$MATRIX_BLOCK" | jq -r .id)" ;;
	"PUT /api/v1/settings") echo "PUT /settings"; api GET /settings ;;
	"POST /api/v1/service-accounts") echo "POST /service-accounts"; echo "{\"name\":\"sa-$(openssl rand -hex 4)\"}" ;;
	"POST /api/v1/service-accounts/{name}/tokens") echo "POST /service-accounts/ci-a/tokens"; echo '{"repositories":["npm-public"]}' ;;
	"POST /api/v1/users") echo "POST /users"; echo "{\"name\":\"u-$(openssl rand -hex 4)\"}" ;;
	"DELETE /api/v1/users/{name}")
		id="delete-$(openssl rand -hex 4)"
		api POST /users -d "{\"name\":\"$id\"}" > /dev/null
		echo "DELETE /users/$id" ;;
	"PATCH /api/v1/users/{name}") echo "PATCH /users/spare"; echo '{"disabled":false}' ;;
	"PUT /api/v1/local-sign-in") echo "PUT /local-sign-in"; echo '{"mode":"all"}' ;;
	*) echo "${1%% *} ${1#* /api/v1}" ;;
	esac
}

# matrix_requested asks for a matrix_exception with requester's session, and prints its ID.
matrix_requested() {
	curl -sSf -b "$(matrix_jar requester)" -X POST "$API/exceptions" -d "$(matrix_exception)" | jq -r .id
}

role_matrix() {
	local route row c who role col want code got method path body lines=0 cred=() cells=()
	check "the matrix covers exactly the routes of api.go's permission table" \
		"$(diff <(printf '%s\n' "${MATRIX_ROUTES[@]}" | sort) \
			<(sed -n '/^var permissions = map/,/^}/p' internal/api/api.go | grep -oE '"[A-Z]+ /api/v1/[^"]*"' | tr -d '"' | sort) > /dev/null && echo same || echo differs)" same
	echo
	echo "Callers: $*"
	for route in "${MATRIX_ROUTES[@]}"; do
		row=$(matrix_row "$route")
		for c in "$@"; do
			who=${c%=*} role=${c##*=} cred=()
			case $c in
			none) ;;
			api) cred=(-H "Authorization: Bearer $(cat "$E2E_DIR/admin-token")") role=admin ;;
			*) cred=(-b "$(matrix_jar "$who")") ;;
			esac
			{ read -r method path; body=$(cat); } <<<"$(matrix_request "$route")"
			code=$(curl -s -o "$E2E_DIR/matrix-body" -w '%{http_code}' ${cred[@]+"${cred[@]}"} -X "$method" ${body:+-d "$body"} "$API$path")
			got=$code
			if grep -q '"a session or a valid api token is required"' "$E2E_DIR/matrix-body" ||
				grep -q 'permission, which none of your roles grants"' "$E2E_DIR/matrix-body"; then
				got="$code gate"
			fi
			if [ "$row" = open ]; then
				want=$(matrix_success "$route")
			elif [ "$c" = none ]; then
				want="401 gate"
			else
				read -r -a cells <<<"$row"
				col=$(matrix_column "$role")
				want="403 gate"
				[ "${cells[$col]}" != yes ] || want=$(matrix_success "$route")
				case $who:$route in *:*:"PUT /api/v1/users/{name}/password") want=400 ;; esac
			fi
			lines=$((lines + 1))
			check "$(printf '%-41s as %-34s %s' "$route" "$c" "$got")" "$got" "$want"
			# sign-out and a password change end the caller's session.
			case $route in "POST /api/v1/sign-out" | "PUT /api/v1/users/{name}/password")
				if [ "$c" != none ] && [ "$c" != api ] && [ "$code" -lt 300 ]; then
					[ "$(matrix_sign_in "$who")" = 200 ] || { echo "FAIL: $who signs in again"; fails=$((fails + 1)); }
				fi ;;
			esac
		done
	done
	echo "role matrix: $lines lines"
	# Nobody approves or denies their own request, an Admin included: each caller whom the table
	# lets decide asks for an exception for their own account, and its approval and its denial
	# each get the route's 403, not the gate's. These checks are not lines of the matrix.
	local own decided=0 reason=()
	for c in "$@"; do
		who=${c%=*} role=${c##*=} cred=()
		case $c in
		none) continue ;;
		api) cred=(-H "Authorization: Bearer $(cat "$E2E_DIR/admin-token")") role=admin ;;
		*) cred=(-b "$(matrix_jar "$who")") ;;
		esac
		read -r -a cells <<<"$(matrix_row "POST /api/v1/exceptions/{id}/approve")"
		[ "${cells[$(matrix_column "$role")]}" = yes ] || continue
		own=$(curl -sSf "${cred[@]}" -X POST "$API/exceptions" -d "$(matrix_exception)" | jq -r .id)
		for method in approve deny; do
			reason=()
			[ "$method" = approve ] || reason=(-d '{"reason":"role matrix"}')
			code=$(curl -s -o "$E2E_DIR/matrix-body" -w '%{http_code}' "${cred[@]}" -X POST ${reason[@]+"${reason[@]}"} "$API/exceptions/$own/$method")
			got="$code $(jq -r .error "$E2E_DIR/matrix-body")"
			check "$(printf '%-41s as %-34s %s' "POST /api/v1/exceptions/{own}/$method" "$c" "$code")" "$got" \
				"403 forbidden: nobody may $method their own exception request"
		done
		decided=$((decided + 1))
	done
	check "callers who may decide refused their own requests" "$decided" "$(printf '%s\n' "$@" | grep -cE '^api$|=(security_analyst|policy_admin|admin)$')"
	# Revoke the exceptions that the matrix approved, so that no exception's rule, which
	# DELETE /api/v1/rules/{id} refuses, is left for a later reset to delete.
	for id in $(api GET "/exceptions?state=approved" | jq -r '.exceptions[].id'); do
		api POST "/exceptions/$id/revoke" > /dev/null
	done
	check "the matrix leaves no exception's rule" "$(api GET /rules | jq '[.rules[] | select(.origin | startswith("exception:"))] | length')" 0
}
