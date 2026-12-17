#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Exercise the publisher against a disposable Git remote and a fake registry.
set -euo pipefail
src=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
git init -q --bare "$work/origin"
git init -qb main "$work/repo"
cd "$work/repo"
git config user.name Test
git config user.email test@example.org
git remote add origin "$work/origin"
mkdir -p scripts/image bin
cp "$src"/{next-version.py,publish.sh,version.sh} scripts/image/

export PATH="$PWD/bin:$PATH"
export GITHUB_REF=refs/heads/main GITHUB_EVENT_PATH="$work/event" GITHUB_STEP_SUMMARY="$work/summary"
export GITHUB_TOKEN=test GITHUB_ACTOR=test GITHUB_REPOSITORY=Owner/decant GITHUB_REPOSITORY_OWNER=Owner
export GITHUB_API_URL=https://api.example.invalid PACKAGE=decant
event() {
    echo "{\"repository\":{\"owner\":{\"type\":\"User\"}$1}}" > "$GITHUB_EVENT_PATH"
}
event ',"private":true'
cat > bin/curl <<'MOCK'
#!/usr/bin/env bash
set -eu
[[ $2 == -o && ${!#} == https://api.example.invalid/users/Owner/packages/container/$PACKAGE/versions* ]]
if [[ -s registry ]]; then
    jq -n --arg version "$(cat registry)" '[{metadata:{container:{tags:[$version]}}}]' > "$3"
else
    echo '[]' > "$3"
fi
echo 200
MOCK
cat > bin/docker <<'MOCK'
#!/usr/bin/env bash
set -eu
case "$1 $2" in
    'login ghcr.io') cat >/dev/null ;;
    'image inspect')
        if [[ $4 == *RepoDigests* ]]; then echo "ghcr.io/owner/$PACKAGE@sha256:test"; else echo tested; fi ;;
    'push '*)
        [[ ${fail_push:-no} == no ]] || exit 1
        echo "${2##*:}" > registry
        echo "$2" >> pushes ;;
    'pull '*) [[ $(cat registry) == "${2##*:}" ]] ;;
    'image rm') ;;
    *) exit 1 ;;
esac
MOCK
cat > scripts/image/build.sh <<'MOCK'
#!/usr/bin/env bash
[[ ${fail_build:-no} == no && "$2" == "ghcr.io/owner/$PACKAGE:${1#v}" ]]
MOCK
cat > scripts/image/smoke.sh <<'MOCK'
#!/usr/bin/env bash
[[ "$1" == "ghcr.io/owner/$PACKAGE@sha256:test" && "$2" == "$(cat registry)" && "$3" == "$(git rev-parse HEAD)" ]]
MOCK
chmod +x bin/* scripts/image/*.sh

commit() {
    git commit -qm "$1" --allow-empty
    git push -q origin main
}
expect() {
    local actual
    actual=$(python3 scripts/image/next-version.py)
    [[ $actual == "$1" ]] || { echo "Expected $1, got $actual" >&2; exit 1; }
}
publish=scripts/image/publish.sh
commit "initial"
git tag -a v0.1.1 -m "prior release"
git tag v0.2.0-rc.1
git tag v99.0
commit "feat(helm): indexed charts (#102)"
commit "ci: automate publishing"
expect v0.2.0
if fail_build=yes "$publish"; then exit 1; fi
[[ ! -e pushes && -z $(git tag -l v0.2.0) ]]
if fail_push=yes "$publish"; then exit 1; fi
[[ ! -e pushes && $(git cat-file -t v0.2.0) == tag ]]
[[ $(git --git-dir="$work/origin" rev-parse 'v0.2.0^{}') == "$(git rev-parse HEAD)" ]]
expect v0.2.0
"$publish"
"$publish"
[[ $(cat pushes) == ghcr.io/owner/decant:0.2.0 ]]
grep -q 'Pin deployments to ghcr.io/owner/decant@sha256:test' "$GITHUB_STEP_SUMMARY"

commit "fix: retry"
expect v0.2.1
echo 0.2.1 > registry
if "$publish"; then exit 1; fi
[[ -z $(git tag -l v0.2.1) && $(wc -l < pushes) == 1 ]]
commit "feat(api)!: change response"
expect v0.3.0
git tag v1.9.9
git tag v1.10.0
commit "maintenance"
expect v1.10.1
git tag -a v1.11.0-rc.1 -m "preview"
GITHUB_REF=refs/tags/v1.11.0-rc.1 GITHUB_REF_NAME=v1.11.0-rc.1 "$publish"
[[ $(cat registry) == 1.11.0-rc.1 ]]
commit "feat: add setting"
expect v1.11.0
commit $'refactor: change setting\n\nBREAKING CHANGE: removed default'
expect v2.0.0
git tag v2.0.0
git checkout -q --detach HEAD~1
expect ""
"$publish"
[[ $(wc -l < pushes) == 2 ]]
git checkout -q --detach v0.2.0
expect v0.2.0
if GITHUB_REF=refs/tags/v2.0.0 GITHUB_REF_NAME=v2.0.0 "$publish"; then exit 1; fi

git checkout -q main
commit "fix: public build"
export PACKAGE=decant-server
for visibility in '' ',"private":null' ',"private":"false"'; do
    event "$visibility"
    if "$publish"; then exit 1; fi
    [[ -z $(git tag -l v2.0.1) && $(wc -l < pushes) == 2 ]]
done
event ',"private":false'
"$publish"
[[ $(tail -n1 pushes) == ghcr.io/owner/decant-server:2.0.1 ]]
grep -q 'Pin deployments to ghcr.io/owner/decant-server@sha256:test' "$GITHUB_STEP_SUMMARY"
echo 'Release tests passed.'
