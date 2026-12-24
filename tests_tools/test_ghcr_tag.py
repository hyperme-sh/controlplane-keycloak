"""Exercise the publisher's real preflight against offline registry responses."""
import os
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/check-ghcr-tag.sh"


@pytest.mark.parametrize("status,body,absent", [
    ("404", '{"errors":[{"code":"NAME_UNKNOWN"}]}', True),
    ("404", '{"errors":[{"code":"MANIFEST_UNKNOWN"}]}', True),
    ("200", '{"errors":[{"code":"MANIFEST_UNKNOWN"}]}', True),
    ("200", '{"errors":[{"code":"DENIED"}]}', False),
    ("401", '{"errors":[{"code":"UNAUTHORIZED"}]}', False),
    ("403", '{"errors":[{"code":"DENIED"}]}', False),
    ("404", '{"errors":[{"code":"NAME_UNKNOWN"},{"code":"DENIED"}]}', False),
    ("404", '{"errors":[]}', False),
    ("404", 'Not Found', False),
    ("404", "", False),
    ("429", '{"errors":[{"code":"MANIFEST_UNKNOWN"}]}', False),
    ("500", '{}', False),
    ("timeout", '', False),
    ("auth-failed", '', False),
])
def test_registry_preflight(tmp_path, status, body, absent):
    curl = tmp_path / "curl"
    curl.write_text("""#!/usr/bin/env bash
set -eu
auth=$(cat)
case "${!#}" in
  'https://ghcr.io/token?service=ghcr.io&scope=repository:owner/image:pull,push')
    [[ "$auth" == 'user = "actor:fixture-secret"' && "$STATUS" != auth-failed ]]
    echo '{"token":"fixture-bearer"}' ;;
  'https://ghcr.io/v2/owner/image/manifests/v1.2.'[345])
    [[ "$auth" == 'header = "Authorization: Bearer fixture-bearer"' ]]
    [[ "$STATUS" != timeout ]] || exit 28
    if [[ "$STATUS" == 200 && "${!#}" == */v1.2.5 ]]; then STATUS=404; fi
    while [[ "$1" != --output ]]; do shift; done
    printf '%s' "$BODY" > "$2"
    printf '%s' "$STATUS" ;;
  *) exit 1 ;;
esac
""")
    curl.chmod(0o755)
    result = subprocess.run(
        ["bash", str(SCRIPT), "owner/image", "v1.2.3"],
        env={**os.environ, "PATH": f"{tmp_path}:{os.environ['PATH']}",
             "STATUS": status, "BODY": body, "GITHUB_ACTOR": "actor",
             "GH_TOKEN": "fixture-secret"},
        capture_output=True, text=True,
    )
    assert (result.returncode == 0) is absent
    if absent:
        assert result.stdout.strip() == ("v1.2.5" if status == "200" else "v1.2.3")
    else:
        assert not result.stdout
    assert "fixture-" not in result.stdout + result.stderr


@pytest.mark.parametrize("tag", ["v01.2.3", "v1.02.3", "v1.2.03"])
def test_noncanonical_tag_stops_before_authentication(tag):
    result = subprocess.run(["bash", str(SCRIPT), "owner/image", tag],
                            env={"PATH": "/usr/bin"}, capture_output=True)
    assert result.returncode == 1
    assert not result.stderr
