"""Read the provider's upstream pin and allocate image patches independently."""
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from xml.etree import ElementTree

POM = Path(__file__).resolve().parents[1] / "keycloak/startup-provider/pom.xml"
SEMVER = r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"


def upstream():
    properties = ElementTree.parse(POM).find("{*}properties")
    version = properties.findtext("{*}keycloak.version")
    digest = properties.findtext("{*}keycloak.digest")
    if not re.fullmatch(SEMVER, version) or not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
        raise ValueError("Invalid Keycloak pin")
    return f"quay.io/keycloak/keycloak:{version}@{digest}"


def next_tag(tags):
    if not isinstance(tags, list):
        raise ValueError("Expected ACR tag inventory")
    version = upstream().split("@")[0].split(":")[1]
    baseline = tuple(map(int, version.split(".")))
    versions = [tuple(map(int, m.groups())) for tag in tags
                if (m := re.fullmatch("v" + SEMVER, tag))]
    major, minor, patch = max([baseline, *versions])
    return f"v{major}.{minor}.{patch + 1}"


def publication_plan(tags, registry_tags, commit):
    versions = {tag: sha for tag, sha in tags if re.fullmatch("v" + SEMVER, tag)}
    existing = [tag for tag, sha in versions.items() if sha == commit]
    if existing:
        tag = max(existing, key=lambda t: tuple(map(int, t[1:].split("."))))
        return tag, "retry", "present" if tag in registry_tags else "missing"
    return next_tag([*registry_tags, *versions]), "new", "missing"


def acr_tags():
    registry = os.environ.get("ACR_NAME", "")
    if not re.fullmatch("[a-z0-9]{5,50}", registry):
        raise ValueError("ACR_NAME must be a registry name")
    result = subprocess.run(
        ["az", "acr", "repository", "show-tags", "-n", registry,
         "--repository", "controlplane-keycloak", "--only-show-errors", "-o", "json"],
        text=True, capture_output=True, timeout=90,
    )
    if result.returncode == 0:
        return json.loads(result.stdout)
    # ACR creates the repository on first push. Accept only the specific
    # Azure CLI diagnostic and never treat partial output as an empty list.
    missing = (
        r'ERROR: (?:[0-9T:.Z+ -]+ )?Error: repository "controlplane-keycloak" is not found\.'
        r'(?: Correlation ID: [0-9a-fA-F-]+\.)?'
    )
    if not result.stdout.strip() and re.fullmatch(missing, result.stderr.strip()):
        return []
    raise RuntimeError("ACR inventory failed: " + result.stderr.strip())


if __name__ == "__main__":
    if sys.argv[1:] == ["plan"]:
        tags = [line.rstrip().split("\t") for line in sys.stdin]
        print(*publication_plan(tags, acr_tags(), os.environ["GITHUB_SHA"]))
    elif sys.argv[1:] == ["next-acr"]:
        print(next_tag(acr_tags()))
    elif sys.argv[1:] == ["next"]:
        print(next_tag(json.load(sys.stdin)))
    elif len(sys.argv) == 1:
        print(upstream())
    else:
        raise SystemExit("Usage: image.py [plan|next|next-acr]")
