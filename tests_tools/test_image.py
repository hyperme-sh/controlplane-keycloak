import importlib.util
from pathlib import Path
from xml.etree import ElementTree

import pytest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("image", ROOT / "scripts/image.py")
image = importlib.util.module_from_spec(spec)
spec.loader.exec_module(image)


def test_provider_and_runtime_share_pin():
    pom = ElementTree.parse(image.POM)
    services = [d for d in pom.findall("{*}dependencies/{*}dependency")
                if d.findtext("{*}artifactId") == "keycloak-services"]
    assert len(services) == 1
    assert services[0].findtext("{*}version") == "${keycloak.version}"
    assert image.upstream().startswith("quay.io/keycloak/keycloak:")
    dockerfile = (ROOT / "keycloak/runtime/Dockerfile").read_text()
    assert "FROM ${KEYCLOAK_BASE}" in dockerfile
    assert "startup-owner-provider.jar" in dockerfile
    assert 'ENTRYPOINT ["/opt/keycloak/bin/keycloak-aca"]' in dockerfile


def test_patch_allocation(monkeypatch):
    monkeypatch.setattr(image, "upstream", lambda: "example:2.3.4@sha256:fixture")
    assert image.next_tag([]) == "v2.3.5"
    assert image.next_tag(["latest", "v2.3.9", "v2.3.10", "v2.3.12-rc", "v1.9.99"]) == "v2.3.11"
    with pytest.raises(ValueError):
        image.next_tag(None)


def test_missing_registry(monkeypatch):
    monkeypatch.delenv("ACR_NAME", raising=False)
    with pytest.raises(ValueError, match="ACR_NAME"):
        image.acr_tags()


def test_first_acr_push_and_existing_inventory(monkeypatch):
    monkeypatch.setenv("ACR_NAME", "fixtureacr")
    missing = ('ERROR: 2026-12-18 02:55:02.081674 Error: repository "controlplane-keycloak" '
               'is not found. Correlation ID: 80d92405-be12-44ff-825d-7dc875700d4c.')
    result = image.subprocess.CompletedProcess([], 1, "", missing)

    def inventory(command, **kwargs):
        assert command[command.index("-n") + 1] == "fixtureacr"
        return result

    monkeypatch.setattr(image.subprocess, "run", inventory)
    assert image.acr_tags() == []
    for message in (missing.replace("controlplane-keycloak", "other"), "access denied",
                    "timeout", "", missing + "\nERROR: unauthorized"):
        result.stderr = message
        with pytest.raises(RuntimeError):
            image.acr_tags()
    result.stderr = missing
    result.stdout = '["v1.2.3"]'
    with pytest.raises(RuntimeError):
        image.acr_tags()
    result.returncode = 0
    assert image.acr_tags() == ["v1.2.3"]
    result.stdout = ""
    with pytest.raises(ValueError):
        image.acr_tags()


def test_git_and_registry_allocation(monkeypatch):
    monkeypatch.setattr(image, "upstream", lambda: "example:2.3.4@sha256:fixture")
    tags = [("v2.3.7", "old"), ("v2.3.10", "current"), ("test-x", "new")]
    assert image.publication_plan(tags, ["v2.3.8"], "new") == ("v2.3.11", "new", "missing")
    assert image.publication_plan(tags, ["v2.3.12"], "new") == ("v2.3.13", "new", "missing")
    assert image.publication_plan(tags, [], "current") == ("v2.3.10", "retry", "missing")
    assert image.publication_plan(tags, ["v2.3.10"], "current") == ("v2.3.10", "retry", "present")
