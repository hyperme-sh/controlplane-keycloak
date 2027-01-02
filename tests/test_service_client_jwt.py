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

@pytest.mark.parametrize("name,setting,audience,scope", [
    ("ai-service", "AI_SERVICE_PRIVATE_KEY", "plane", "plane.ai"),
    ("aiuditor", "AIUDITOR_PRIVATE_KEY", "verification", "verification.status"),
])
def test_review_registration(name, setting, audience, scope):
    service = dict(name=name, clientId=f"svc-{name}", keySetting=setting, audience=audience, scope=scope)
    result = S["review_registration"](service, [_jwk("current"), _jwk("next")])
    client = result["client"]
    assert client["clientId"] == service["clientId"]
    assert client["clientAuthenticatorType"] == "client-jwt"
    assert client["serviceAccountsEnabled"] and not client["publicClient"]
    assert not any(client[field] for field in (
        "standardFlowEnabled", "implicitFlowEnabled", "directAccessGrantsEnabled", "fullScopeAllowed"))
    assert client["defaultClientScopes"] == ["basic"]
    assert client["optionalClientScopes"] == [scope]
    assert client["protocolMappers"][0]["config"]["claim.value"] == "service"
    optional = result["clientScope"]
    assert optional["name"] == scope
    assert optional["attributes"]["include.in.token.scope"] == "true"
    mapper, = optional["protocolMappers"]
    assert mapper["config"] == {"included.custom.audience": audience, "access.token.claim": "true",
                                "id.token.claim": "false"}
    for change in ({"audience": "verification" if audience == "plane" else "plane"},
                   {"scope": "verification.grants"}, {"scope": "plane.tasks"},
                   {"clientId": "controlplane-m2m"}, {"keySetting": "OTHER_KEY"}):
        with pytest.raises(S["ServiceClientJwtError"]):
            S["review_registration"](service | change, [_jwk("current")])
