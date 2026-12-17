#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# shellcheck disable=SC1091
set -euo pipefail
umask 077
export E2E_API=${E2E_API:-127.0.0.1:19201} E2E_GW=${E2E_GW:-127.0.0.1:19200} E2E_DEBUG=${E2E_DEBUG:-127.0.0.1:19202}
upstream=${E2E_UPSTREAM:-127.0.0.1:19203}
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
db <<'SQL'
WITH RECURSIVE rows(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM rows WHERE n<10001)
INSERT INTO audit_event
SELECT printf('00000000-0000-7000-8000-%012d',n), 'pull-'||n, (SELECT at FROM audit_event WHERE request_id='recent-serve'), kind,
       CASE WHEN n=10001 THEN 'security-analyst' ELSE consumer_id END, consumer_kind,
       credential_id, '["private-group"]', '192.0.2.1', actor, repo, ecosystem, 'is-number', '7.0.0',
       effect, enforced, basis, reason, rule_id, finding_ids, top_severity, policy_gen, findings_gen,
       '{"reason":"private-detail"}'
FROM rows JOIN audit_event ON request_id=CASE WHEN n%2=0 THEN 'refusal' ELSE 'recent-serve' END;
SQL

mkdir "$E2E_DIR"/{registry,package}
echo '{"name":"is-number","version":"7.0.0"}' > "$E2E_DIR/package/package.json"
tgz=$E2E_DIR/registry/is-number%2F-%2Fis-number-7.0.0.tgz
tar -czf "$tgz" -C "$E2E_DIR" package
integrity=sha512-$(openssl dgst -sha512 -binary "$tgz" | openssl base64 -A)
jq --arg hash "$integrity" '.versions["7.0.0"].dist.integrity = $hash' \
	internal/adapter/npm/testdata/full/is-number.json > "$E2E_DIR/registry/is-number"
go build -o bin/fakeupstream ./cmd/fakeupstream
bin/fakeupstream -dir "$E2E_DIR/registry" -addr "$upstream" > "$E2E_DIR/upstream.log" &
pid=$!
scripts/slice-e2e/serve.sh -nowait -osv http://127.0.0.1:19204 -upstream "http://$upstream"
matrix_person developer developer
matrix_person security-analyst security_analyst
export OUT=$E2E_DIR
npm_setup
echo '{"name":"export-install","version":"1.0.0","private":true}' > "$E2E_DIR/npm/project/package.json"
node scripts/slice-e2e/ui-export.mjs
