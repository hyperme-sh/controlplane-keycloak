"""Read the provider's upstream pin and allocate image patches independently."""
import json
import re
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


if __name__ == "__main__":
    print(next_tag(json.load(sys.stdin)) if sys.argv[1:] == ["next"] else upstream())
