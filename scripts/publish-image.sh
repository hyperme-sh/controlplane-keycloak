#!/usr/bin/env bash
set -euo pipefail
registry=acrfybercg47
acr="$registry.azurecr.io/controlplane-keycloak"
ghcr=ghcr.io/hyperme-sh/controlplane-keycloak
current_main() {
  test "$(gh api "repos/$GITHUB_REPOSITORY/git/ref/heads/main" --jq .object.sha)" = "$GITHUB_SHA"
}
digest() {
  docker buildx imagetools inspect "$1" --format '{{json .Manifest}}' | jq -er .digest
}
head_sha=$(gh api "repos/$GITHUB_REPOSITORY/git/ref/heads/main" --jq .object.sha)
if [[ "$head_sha" != "$GITHUB_SHA" ]]; then echo "Superseded main build"; exit 0; fi
printf '%s' "$GH_TOKEN" | docker login ghcr.io -u "$GITHUB_ACTOR" --password-stdin
az acr login --name "$registry" --only-show-errors
# The existing ACR repository includes the legacy ACA tags. Never assume an
# empty inventory on a registry error or replace a previously allocated tag.
tag=$(az acr repository show-tags -n "$registry" --repository controlplane-keycloak -o json |
  python3 scripts/image.py next)
if docker manifest inspect "$ghcr:$tag" >/dev/null 2>"$DOCKER_CONFIG/lookup.err"; then
  echo "Refusing to replace $ghcr:$tag" >&2
  exit 1
fi
grep -Eq '^(no such manifest: |manifest unknown|name unknown)' "$DOCKER_CONFIG/lookup.err" ||
  { cat "$DOCKER_CONFIG/lookup.err" >&2; exit 1; }
docker tag "keycloak-build:$GITHUB_SHA" "$acr:$tag"
docker push "$acr:$tag"
sha=$(digest "$acr:$tag")
az acr repository update -n "$registry" --image "controlplane-keycloak:$tag" \
  --write-enabled false --delete-enabled false -o none
copy_image() {
  docker buildx imagetools create --prefer-index=false -t "$1" "$acr@$sha"
  test "$(digest "$1")" = "$sha"
}
copy_image "$ghcr:$tag"
printf '%s %s %s\n' "$GITHUB_SHA" "$tag" "$sha" >> "$GITHUB_STEP_SUMMARY"
current_main
copy_image "$ghcr:latest"
copy_image "$acr:latest"
