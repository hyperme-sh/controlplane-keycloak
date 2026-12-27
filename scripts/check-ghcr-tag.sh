#!/usr/bin/env bash
# A first push can lack the entire package, not just the proposed version.
set -euo pipefail
repository=$1
tag=$2
[[ "$tag" =~ ^v(0|[1-9][0-9]*)[.](0|[1-9][0-9]*)[.](0|[1-9][0-9]*)$ ]] || exit 1
response=$(mktemp)
trap 'rm -f -- "$response"' EXIT

# Supply credentials over stdin and never follow redirects with auth headers.
token=$(printf 'user = "%s:%s"\n' "$GITHUB_ACTOR" "$GH_TOKEN" |
  curl --disable --config - --silent --show-error --fail --max-time 30 \
    "https://ghcr.io/token?service=ghcr.io&scope=repository:$repository:pull,push" |
  jq -er '.token | select(type == "string" and length > 0)')
for ((attempt=0; attempt<100; attempt++)); do
  status=$(printf 'header = "Authorization: Bearer %s"\n' "$token" |
    curl --disable --config - --silent --show-error --max-time 30 \
      -H 'Accept: application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.docker.distribution.manifest.v2+json' \
      --output "$response" --write-out '%{http_code}' \
      "https://ghcr.io/v2/$repository/manifests/$tag")
  [[ "$status" == 200 ]] || break
  if [[ "${3:-}" == retry ]]; then
    echo present
    exit 0
  fi
  patch=${tag##*.}
  tag="${tag%.*}.$((10#$patch + 1))"
done
if [[ "$status" != 404 ]] || ! jq -se '
  length == 1 and (.[0].errors | type == "array" and length > 0 and
  all(.[]; .code == "NAME_UNKNOWN" or .code == "MANIFEST_UNKNOWN"))
' "$response" >/dev/null; then
  echo "Cannot establish absence of ghcr.io/$repository:$tag (HTTP $status)" >&2
  exit 1
fi
echo "$tag"
