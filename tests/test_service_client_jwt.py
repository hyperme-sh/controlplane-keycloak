import runpy
from pathlib import Path

import pytest

S = runpy.run_path(str(Path(__file__).resolve().parents[1] / "keycloak/service_client_jwt.py"))


def _jwk(kid: str, x: str = "abc", y: str = "def") -> dict:
    return {"kty": "EC", "crv": "P-384", "kid": kid, "alg": "ES384", "use": "sig", "x": x, "y": y}


def test_auth_attributes_require_inline_jwks_string():
    attrs = S["auth_attributes"]()
    assert attrs["use.jwks.string"] == "true"
    assert attrs["use.jwks.url"] == "false"
    assert attrs["token.endpoint.auth.signing.alg"] == "ES384"


def test_merge_client_uses_client_jwt_without_secrets():
    merged = S["merge_client_auth"]({"clientId": "svc-demo", "secret": "remove-me"}, [_jwk("a")])
    assert merged["clientAuthenticatorType"] == "client-jwt"
    assert "secret" not in merged
    assert merged["attributes"]["jwks.string"] == S["jwks_string"]([_jwk("a")])


def test_two_keys_require_distinct_kids():
    payload = S["jwks_string"]([_jwk("one", x="1", y="2"), _jwk("two", x="3", y="4")])
    keys = __import__("json").loads(payload)["keys"]
    assert {item["kid"] for item in keys} == {"one", "two"}


def test_rejects_duplicate_kids():
    with pytest.raises(S["ServiceClientJwtError"]):
        S["jwks_string"]([_jwk("same"), _jwk("same", x="9", y="8")])


def test_key_related_patch_preserves_unrelated_fields():
    observed = {"clientId": "svc-demo", "protocolMappers": [{"name": "keep"}],
                "attributes": {"custom": "value"}, "clientAuthenticatorType": "client-secret"}
    patch = S["key_related_patch"](observed, [_jwk("kid")])
    assert patch["clientAuthenticatorType"] == "client-jwt"
    assert patch["attributes"]["custom"] == "value"
    assert "protocolMappers" not in patch


def test_key_related_patch_sets_confidential_client():
    observed = {"clientId": "svc-demo", "publicClient": True, "clientAuthenticatorType": "client-secret"}
    patch = S["key_related_patch"](observed, [_jwk("kid")])
    assert patch["publicClient"] is False