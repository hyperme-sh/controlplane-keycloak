#!/usr/bin/env bash
set -euo pipefail
: "${ACR_NAME:?}"
[[ "$ACR_NAME" =~ ^[a-z0-9]{5,50}$ ]]
acr="$ACR_NAME.azurecr.io/controlplane-keycloak"
ghcr=ghcr.io/hyperme-sh/controlplane-keycloak

printf '%s' "$GH_TOKEN" | docker login ghcr.io -u "$GITHUB_ACTOR" --password-stdin
az acr login --name "$ACR_NAME" --only-show-errors
plan=$(gh api --paginate "repos/$GITHUB_REPOSITORY/tags?per_page=100" \
  --jq '.[] | [.name,.commit.sha] | @tsv' | python3 scripts/image.py plan)
read -r tag mode acr_status <<< "$plan"
candidate=$(bash scripts/check-ghcr-tag.sh "${ghcr#ghcr.io/}" "$tag" "$mode")
if [[ "$mode" == new ]]; then
  tag=$candidate
  gh api --method POST "repos/$GITHUB_REPOSITORY/git/refs" \
    -f "ref=refs/tags/$tag" -f "sha=$GITHUB_SHA" --silent
fi

push_image() {
  docker tag "keycloak-build:$GITHUB_SHA" "$1"
  docker push "$1"
}
if [[ "$acr_status" == missing ]]; then push_image "$acr:$tag"; fi
if [[ "$candidate" != present ]]; then push_image "$ghcr:$tag"; fi
head_sha=$(gh api "repos/$GITHUB_REPOSITORY/git/ref/heads/main" --jq .object.sha)
if [[ "$head_sha" == "$GITHUB_SHA" ]]; then
  push_image "$ghcr:latest"
  push_image "$acr:latest"
fi
printf 'Published %s as %s in GHCR and ACR\n' "$GITHUB_SHA" "$tag" >> "$GITHUB_STEP_SUMMARY"
