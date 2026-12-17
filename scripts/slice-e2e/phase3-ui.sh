#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# DECANT_PYTHON=/path/to/python3 scripts/slice-e2e/phase3-ui.sh
set -euo pipefail
export E2E_DIR=${E2E_DIR:-data/slice-e2e-phase3-ui}
export E2E_GATEWAY_URL=http://${E2E_GW:-127.0.0.1:19170}
# shellcheck source=scripts/slice-e2e/phase3.sh disable=SC1091
source "$(dirname "$0")/phase3.sh"
matrix_person policy-admin policy_admin
browser() { node scripts/slice-e2e/phase3-ui.mjs "$@"; }
refused() { check "$c: $1" "$(failed) ${installed:?} ${effect:?} ${reason:?}" "yes none block rule_block"; }

begin A "A refusal, a temporary exception and revocation"
for c in $CLIENTS; do
	read -r _ name version <<<"$(target_of "$c")"
	block_rule "$c" "$name" "$version"
	pull "$c" alice "$name" "$version"
	refused "Alice is blocked before approval"
	case $c in
	npm) grep -Fq "details at http://$E2E_API/requests/$rid" "$OUT/npm.err" ;;
	pip) [ -n "$rid" ] ;;
	esac
	browser approve "$c" "$(package_of "$c" "$name")" "$version" "$rid"
	pull "$c" alice "$name" "$version"
	check "$c: Alice can install the exception version" "${status:?} ${installed:?} ${effect:?} ${reason:?}" "0 $version allow rule_allow"
	pull "$c" carol "$name" "$version"
	refused "Carol cannot use Alice's exception"
done
expire_wait "$(cat "$E2E_DIR/last-expiry")"
for c in $CLIENTS; do
	read -r _ name version <<<"$(target_of "$c")"
	pull "$c" alice "$name" "$version"
	refused "the exception expired"
	browser revoke "$c" "$(package_of "$c" "$name")" "$version" "$rid"
	pull "$c" alice "$name" "$version"
	refused "the exception was revoked"
done
browser malware
revoke_approved dex2:bob
finish

begin B "Pulled packages, file checks and personal tokens"
browser developer
finish

begin C "Audit history, dashboards and predicted rule changes"
pull npm alice ms 2.1.3
check "Alice pulled the preview target" "${status:?} ${installed:?}" "0 2.1.3"
browser policy
pull npm alice ms 2.1.3
c=npm
refused "the rule blocks the version from the preview"
browser delete
pull npm alice ms 2.1.3
check "Alice can install again after deletion" "${status:?} ${installed:?}" "0 2.1.3"
finish

begin D "Untrusted text and cross-origin forms"
browser hostile
scripts/slice-e2e/ui-smoke.sh
finish
say "Result: ${fails:?} failed checks"
[ "${fails:?}" = 0 ]
