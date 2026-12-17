#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
set -euo pipefail
image=$1
version=$2
revision=$3
[[ $(docker image inspect -f '{{.Config.User}}' "$image") == 65532:65532 ]]
[[ $(docker image inspect -f '{{index .Config.Labels "org.opencontainers.image.version"}}' "$image") == "$version" ]]
[[ $(docker image inspect -f '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$image") == "$revision" ]]
[[ $(docker image inspect -f '{{index .Config.Labels "org.opencontainers.image.licenses"}}' "$image") == AGPL-3.0-or-later ]]
[[ $(docker run --rm "$image" version) == "decant $version" ]]
docker run --rm --entrypoint trivy "$image" --version
docker run --rm --entrypoint cache-inventory "$image" -h >/dev/null 2>&1

work=$(mktemp -d)
cleanup() {
    local status=$?
    if [[ -n ${container:-} ]]; then
        if [[ $status != 0 ]]; then docker logs "$container" >&2; fi
        docker rm -f "$container" >/dev/null
    fi
    rm -rf "$work"
}
trap cleanup EXIT

# The image carries the project's licence and the notices of what it ships.
licensed=$(docker create "$image")
docker cp "$licensed:/usr/share/licenses" "$work/licenses" >/dev/null
docker rm "$licensed" >/dev/null
cmp LICENSE "$work/licenses/decant/LICENSE"
cmp NOTICE "$work/licenses/decant/NOTICE"
cmp THIRD_PARTY_NOTICES.md "$work/licenses/decant/THIRD_PARTY_NOTICES.md"
cmp LICENSES/Apache-2.0.txt "$work/licenses/decant/LICENSES/Apache-2.0.txt"
present() { [[ -s $1 ]]; }
present "$work/licenses/decant/go/LICENSE"
present "$work/licenses/decant/go/PATENTS"
present "$work"/licenses/decant/modules/modernc.org/sqlite@*/LICENSE
present "$work"/licenses/decant/modules/go.yaml.in/yaml/v3@*/NOTICE
present "$work/licenses/trivy/go/LICENSE"
present "$work"/licenses/trivy/modules/github.com/aquasecurity/trivy@*/LICENSE
present "$work"/licenses/trivy/modules/github.com/aquasecurity/trivy@*/NOTICE
present "$work"/licenses/trivy/modules/github.com/hashicorp/hcl/v2@*/LICENSE
present "$work"/licenses/trivy/modules/github.com/klauspost/compress@*/zstd/internal/xxhash/LICENSE.txt
present "$work/licenses/ca-certificates/copyright"
present "$work/licenses/ca-certificates/version"
cat >"$work/config.json" <<'JSON'
{
  "listen": {"api": ":8080", "gateway": ":8081"},
  "database": "/var/lib/decant/decant.db",
  "blob_dir": "/var/lib/decant/blobs",
  "osv": {"base_url": "http://127.0.0.1:1"},
  "repositories": [{"id": "npm", "ecosystem": "npm", "upstream": "http://127.0.0.1:1"}]
}
JSON
chmod 644 "$work/config.json"
export DECANT_BOOTSTRAP_TOKEN
DECANT_BOOTSTRAP_TOKEN=$(openssl rand -hex 32)
container=$(docker run -d --read-only --tmpfs /tmp --tmpfs /var/lib/decant:uid=65532,gid=65532 \
    -p 127.0.0.1::8080 -p 127.0.0.1::8081 -e DECANT_BOOTSTRAP_TOKEN \
    -v "$work/config.json:/etc/decant/config.json:ro" "$image")
api=http://$(docker port "$container" 8080/tcp)
gateway=http://$(docker port "$container" 8081/tcp)
curl -fsS --retry 10 --retry-delay 1 --retry-all-errors -o "$work/health.json" "$api/api/v1/health"
jq -e '.status == "ok"' "$work/health.json"
curl -fsS "$api/" | grep -F '<title>decant</title>'
[[ $(curl -sS -o /dev/null -w '%{http_code}' "$gateway/npm/example") == 401 ]]
docker stop "$container" >/dev/null
[[ $(docker wait "$container") == 0 ]]
echo "Verified $image ($version, $revision)"
