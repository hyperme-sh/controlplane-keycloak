"""Production import cannot inherit fixture credentials or permissive redirects."""
import json
import runpy
import sys
from pathlib import Path

import pytest

module = runpy.run_path(str(Path(__file__).resolve().parents[1] /
                           "keycloak" / "production_realm.py"))
render = module["render"]
CALLBACKS = {
    "fyberlabs-web": "https://fyberlabs.com/auth/callback",
    "controlplane-frontend": "https://portal.hyperme.sh/api/auth/callback/keycloak",
    "s3rch-web": "https://s3r.ch/",
    "windage-web": "https://tennesseewindage.com/auth/callback",
}


def test_production_import_leaves_login_disabled():
    realm = render(CALLBACKS)
    assert realm["realm"] == "controlplane"
    assert realm["sslRequired"] == "all"
    for field in ("webAuthnPolicySignatureAlgorithms", "webAuthnPolicyPasswordlessSignatureAlgorithms"):
        assert realm[field] == ["ES384"]
    assert not realm["users"] and not realm["identityProviders"]
    for client in realm["clients"]:
        assert client["redirectUris"] == [CALLBACKS[client["clientId"]]]
        assert client["attributes"]["pkce.code.challenge.method"] == "S256"
        assert not client["enabled"] and not client["directAccessGrantsEnabled"]
        assert "secret" not in client
        assert client["fullScopeAllowed"] is False
        assert client["defaultClientScopes"] == ["basic", "email", "profile", "acr"]
        assert client["optionalClientScopes"] == []


@pytest.mark.parametrize("callback", [
    "https://test.s3r.ch/auth/callback", "http://s3r.ch/auth/callback",
    "https://s3r.ch/auth/\x00callback", "https://s3r.ch/auth/<callback>",
    "https://s3r.ch/api/identity/oauth/callback", "https://s3r.ch/feed//",
    "https://s3r.ch/*", "https://s3r.ch:443/auth/callback",
    "https://s3r.ch@foreign.example/auth/callback", "https://s3r.ch/auth/../callback",
])
def test_production_import_refuses_noncanonical_callbacks(callback):
    with pytest.raises(ValueError, match="Exact production callback"):
        render(CALLBACKS | {"s3rch-web": callback})


def test_production_static_pages_use_only_configured_origins():
    pages = ["https://s3r.ch/", "https://www.s3r.ch/feed", "https://www.s3r.ch/feed/"]
    realm = render(CALLBACKS | {"s3rch-web": pages})
    client = next(c for c in realm["clients"] if c["clientId"] == "s3rch-web")
    assert client["redirectUris"] == pages
    assert client["webOrigins"] == ["https://s3r.ch", "https://www.s3r.ch"]
    with pytest.raises(ValueError):
        render(CALLBACKS | {"s3rch-web": pages + ["https://test.s3r.ch/"]})


def test_production_enrollment_audience_is_access_only():
    realm = render(CALLBACKS)
    client = next(c for c in realm["clients"] if c["clientId"] == "s3rch-web")
    audience, = [m for m in client["protocolMappers"] if m["protocolMapper"] == "oidc-audience-mapper"]
    assert audience["config"] == {
        "included.custom.audience": "s3rch-sea-enrollment",
        "id.token.claim": "false",
        "access.token.claim": "true",
    }
    assert not client["enabled"]


def test_only_portal_has_the_production_logout_return():
    for client in render(CALLBACKS)["clients"]:
        attributes = client["attributes"]
        if client["clientId"] == "controlplane-frontend":
            assert attributes["post.logout.redirect.uris"] == "https://portal.hyperme.sh/signed-out"
        else:
            assert "post.logout.redirect.uris" not in attributes


def test_only_portal_maps_the_issuer_terms_timestamp():
    for client in render(CALLBACKS)["clients"]:
        terms = [m["config"] for m in client.get("protocolMappers", [])
                 if m["config"].get("claim.name") == "terms_and_conditions"]
        if client["clientId"] == "controlplane-frontend":
            mapper, = terms
            assert mapper["user.attribute"] == "hypermesh_portal_terms_v1"
            assert mapper["jsonType.label"] == "long"
            assert mapper["access.token.claim"] == "true"
        else:
            assert not terms


def test_portal_only_bootstrap(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["production_realm.py", "--portal-only"])
    module["main"]()
    expected = render(CALLBACKS)
    expected["clients"] = [client for client in expected["clients"]
                           if client["clientId"] == "controlplane-frontend"]
    assert json.loads(capsys.readouterr().out) == expected


def test_partial_file_still_requires_all_sites():
    with pytest.raises(ValueError, match="All four"):
        render({"controlplane-frontend": CALLBACKS["controlplane-frontend"]})
