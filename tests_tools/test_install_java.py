"""A transport error permits fallback. Unverified bytes never reach tar."""
import os
from pathlib import Path
import subprocess

import pytest


@pytest.mark.parametrize(("status", "calls"), [("0", ["gh"]), ("1", ["gh", "curl"])])
def test_reject_unverified_java(tmp_path, status, calls):
    installer = Path(__file__).resolve().parents[1] / "scripts/install-java.sh"
    stubs = {
        "gh": """
            test "$GH_TOKEN" = fixture
            echo gh >> calls
            echo invalid
            exit "$API_STATUS"
        """,
        "curl": """
            test -z "${GH_TOKEN:-}"
            echo curl >> calls
            echo invalid > "${!#}"
        """,
        "tar": "echo tar >> calls",
    }
    for name, body in stubs.items():
        tool = tmp_path / name
        tool.write_text("#!/bin/bash -eu\n" + body)
        tool.chmod(0o700)

    result = subprocess.run(
        ["bash", str(installer)], cwd=tmp_path, check=False,
        env={
            "PATH": f"{tmp_path}:{os.defpath}",
            "GH_TOKEN": "fixture",
            "API_STATUS": status,
            "RUNNER_TEMP": str(tmp_path),
            "GITHUB_PATH": "path",
            "GITHUB_ENV": "env",
        },
    )
    assert result.returncode == 1
    assert (tmp_path / "calls").read_text().splitlines() == calls
    assert not (tmp_path / "path").exists()
    assert not (tmp_path / "env").exists()
    assert not list(tmp_path.glob("java.*"))
