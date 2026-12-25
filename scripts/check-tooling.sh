#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
unset PYTHONPATH UV_NO_SYNC
bash scripts/build-startup-provider.sh
uv lock --check
uv sync --frozen --python 3.13  # NOSONAR: locked dependencies; the project itself builds once here
uv run --no-sync python -m compileall -q keycloak tests_native
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
uv run --no-sync pytest -q tests tests_tools --junitxml="$scratch/source.xml"
uv run --no-sync python scripts/build_archive.py "$scratch"

uv export --frozen --no-emit-project --format requirements-txt --output-file "$scratch/requirements.txt" >/dev/null
uv venv --python 3.13 "$scratch/venv"
uv pip sync --python "$scratch/venv/bin/python" "$scratch/requirements.txt"
(cd "$scratch/extracted" && "$scratch/venv/bin/python" -I -m pytest -q -c pyproject.toml tests tests_tools --junitxml="$scratch/archive.xml")

python3 scripts/verify-test-results.py "$scratch/source.xml" "$scratch/archive.xml"
if [[ -n "${TEST_EVIDENCE_DIR:-}" ]]; then
  mkdir -p "$TEST_EVIDENCE_DIR"
  (cd "$scratch" && sha256sum controlplane-keycloak.tar.gz) > "$TEST_EVIDENCE_DIR/archive.sha256"
  cp "$scratch/source.xml" "$scratch/archive.xml" "$TEST_EVIDENCE_DIR/"
fi

# Retain the exact validated bytes for the release channel; never rebuild them.
if [[ -n "${RELEASE_ARTIFACT_DIR:-}" ]]; then
  mkdir -p "$RELEASE_ARTIFACT_DIR"
  cp "$scratch/controlplane-keycloak.tar.gz" "$RELEASE_ARTIFACT_DIR/"
fi
