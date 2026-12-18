#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
context=$(mktemp -d)
trap 'rm -rf "$context"' EXIT
(
  cd keycloak/runtime
  export GO111MODULE=off CGO_ENABLED=0
  go test .
  go build -trimpath -o "$context/keycloak-aca" .
)
cp keycloak/runtime/Dockerfile "$context/"
cp -R keycloak/themes "$context/"
cp keycloak/startup-provider/target/startup-entra-provider-0.1.2.jar "$context/startup-owner-provider.jar"
base=$(python3 scripts/image.py)
# Check the version still identifies the reviewed OCI index before building.
test "$(docker buildx imagetools inspect "${base%@*}" --format '{{json .Manifest}}' | jq -er .digest)" = "${base#*@}"
docker build --platform linux/amd64 --build-arg "KEYCLOAK_BASE=$base" \
  --label "org.opencontainers.image.revision=$GITHUB_SHA" \
  --label "org.opencontainers.image.source=$GITHUB_SERVER_URL/$GITHUB_REPOSITORY" \
  -t "keycloak-build:$GITHUB_SHA" "$context"
