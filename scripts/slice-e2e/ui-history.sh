#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
set -euo pipefail
umask 077
export E2E_API=${E2E_API:-127.0.0.1:18701} E2E_GW=${E2E_GW:-127.0.0.1:18700} E2E_DEBUG=${E2E_DEBUG:-127.0.0.1:18702}
E2E_DIR=$(mktemp -d)
export E2E_DIR
source scripts/slice-e2e/lib.sh
source scripts/slice-e2e/role-matrix.sh

cleanup() {
	scripts/slice-e2e/serve.sh -stop
	if [[ -n ${pid:-} ]]; then
		kill "$pid" 2>/dev/null || true
		wait "$pid" || true
	fi
	rm -rf -- "$E2E_DIR"
}
trap cleanup EXIT
go run ./scripts/slice-e2e/seedhistory "$E2E_DIR/decant.db"
scripts/slice-e2e/serve.sh -nowait -osv http://127.0.0.1:18707 -upstream http://127.0.0.1:18708
matrix_person developer developer
matrix_person developer2 developer
matrix_person security-analyst security_analyst
node scripts/slice-e2e/ui-history.mjs
scripts/slice-e2e/serve.sh -stop

jq '.audit_retention={"days":30,"allow_unexported":true}' "$E2E_DIR/config.json" > "$E2E_DIR/pruned.json"
bin/decant serve -config "$E2E_DIR/pruned.json" 2>>"$E2E_DIR/serve.log" &
pid=$!
for _ in {1..100}; do
	kill -0 "$pid"
	if curl -s -o /dev/null "$API/me" && [[ $(db 'select count(*) from audit_retention_state') == 1 ]]; then break; fi
	sleep 0.1
done
node scripts/slice-e2e/ui-history.mjs --pruned
