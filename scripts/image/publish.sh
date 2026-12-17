#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
set -euo pipefail
git merge-base --is-ancestor HEAD origin/main || {
    echo "Release commit must be on main." >&2
    exit 1
}
revision=$(git rev-parse HEAD)
case "$GITHUB_REF" in
    refs/heads/main)
        tag=$(python3 scripts/image/next-version.py)
        if [[ -z $tag ]]; then exit 0; fi
        ;;
    refs/tags/v*) tag=$GITHUB_REF_NAME ;;
    *) echo "Expected main or a version tag." >&2; exit 1 ;;
esac
version=$(scripts/image/version.sh "$tag")
tagged=false
if git show-ref --verify --quiet "refs/tags/$tag"; then
    [[ $(git rev-parse "refs/tags/$tag^{commit}") == "$revision" ]] || {
        echo "$tag belongs to another commit." >&2
        exit 1
    }
    tagged=true
elif [[ $GITHUB_REF != refs/heads/main ]]; then
    echo "Missing release tag $tag." >&2
    exit 1
fi
# Public builds go to a package that private builds never touch, because a public package cannot become private again.
case $(jq '.repository.private' "$GITHUB_EVENT_PATH") in
    false) package=decant-server ;;
    true) package=${GITHUB_REPOSITORY#*/} ;;
    *) echo 'Unknown repository visibility.' >&2; exit 1 ;;
esac
repository="ghcr.io/${GITHUB_REPOSITORY_OWNER,,}/${package,,}"
image="$repository:$version"

export DOCKER_CONFIG
DOCKER_CONFIG=$(mktemp -d)
trap 'rm -rf "$DOCKER_CONFIG"' EXIT
echo "$GITHUB_TOKEN" | docker login ghcr.io -u "$GITHUB_ACTOR" --password-stdin

# A new package returns 404 until the first push. Other API errors must stop publication.
case $(jq -r '.repository.owner.type' "$GITHUB_EVENT_PATH") in
    User) namespace=users ;;
    Organization) namespace=orgs ;;
    *) echo 'Unknown GitHub package owner type.' >&2; exit 1 ;;
esac
url="$GITHUB_API_URL/$namespace/$GITHUB_REPOSITORY_OWNER/packages/container/$package/versions"
published=false
for ((page=1; ; page++)); do
    response="$DOCKER_CONFIG/versions.json"
    status=$(curl -sS -o "$response" -w '%{http_code}' -H "Authorization: Bearer $GITHUB_TOKEN" \
        "$url?per_page=100&page=$page")
    if [[ $status == 404 && $page == 1 ]]; then break; fi
    if [[ $status != 200 ]]; then
        echo "Cannot check existing package versions (HTTP $status)." >&2
        exit 1
    fi
    jq -e 'type == "array" and all(.[]; .metadata.container.tags | type == "array")' "$response" >/dev/null
    if jq -e --arg tag "$version" 'any(.[].metadata.container.tags[]; . == $tag)' "$response" >/dev/null; then
        published=true
        break
    fi
    if [[ $(jq length "$response") -lt 100 ]]; then break; fi
done

if [[ $published == true ]]; then
    if [[ $tagged == false ]]; then
        echo "Refusing to reuse $image without a matching Git tag." >&2
        exit 1
    fi
    echo "Verifying existing $image without pushing it again."
else
    scripts/image/build.sh "$tag" "$image"
    tested=$(docker image inspect -f '{{.Id}}' "$image")
    # Reserve the version only after the local smoke test. A retry can finish a failed upload.
    if [[ $tagged == false ]]; then
        git -c user.name='github-actions[bot]' -c user.email='41898282+github-actions[bot]@users.noreply.github.com' \
            tag -a "$tag" -m "Decant $tag"
        git push origin "refs/tags/$tag"
    fi
    docker push "$image"
    docker image rm "$image"
fi
docker pull "$image"
if [[ $published == false ]]; then
    [[ $(docker image inspect -f '{{.Id}}' "$image") == "$tested" ]]
fi
pinned=$(docker image inspect -f '{{index .RepoDigests 0}}' "$image")
[[ $pinned == "$repository@sha256:"* ]]
scripts/image/smoke.sh "$pinned" "$version" "$revision"
printf 'Published and verified %s\n\nPin deployments to %s\n' "$image" "$pinned" | tee -a "$GITHUB_STEP_SUMMARY"
