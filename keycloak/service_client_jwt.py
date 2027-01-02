"""Shared Keycloak settings for ES384 private_key_jwt service clients.

The reconciler applies these attributes and inline JWKS when registering service
clients. Keycloak 26.8.4 requires use.jwks.string=true or it ignores jwks.string.
"""

from __future__ import annotations

import json
import re
from typing import Any

CLIENT_AUTHENTICATOR = "client-jwt"
SIGNING_ALG = "ES384"
REQUIRED_JWK_FIELDS = ("kty", "crv", "kid", "alg", "use", "x", "y")
EC_P384 = {"kty": "EC", "crv": "P-384", "alg": SIGNING_ALG, "use": "sig"}


class ServiceClientJwtError(ValueError):
    """Invalid service client JWT settings; messages never contain key material."""


def auth_attributes() -> dict[str, str]:
    return {
        "use.jwks.url": "false",
        "use.jwks.string": "true",
        "token.endpoint.auth.signing.alg": SIGNING_ALG,
    }


def normalize_public_jwk(jwk: dict[str, Any]) -> dict[str, str]:
    if not isinstance(jwk, dict):
        raise ServiceClientJwtError("Each public JWK must be an object")
    kid = jwk.get("kid")
    if not isinstance(kid, str) or not kid or len(kid) > 128 or re.search(r'[\s"\\]', kid):
        raise ServiceClientJwtError("Each public JWK needs a distinct kid")
    for field in REQUIRED_JWK_FIELDS:
        if field not in jwk:
            raise ServiceClientJwtError(f"Each public JWK must include {field}")
    if jwk.get("kty") != "EC" or jwk.get("crv") != "P-384":
        raise ServiceClientJwtError("Service client keys must be EC P-384")
    if jwk.get("alg") != SIGNING_ALG or jwk.get("use") != "sig":
        raise ServiceClientJwtError("Service client JWK alg and use must be ES384 and sig")
    if not isinstance(jwk.get("x"), str) or not isinstance(jwk.get("y"), str):
        raise ServiceClientJwtError("Service client JWK coordinates must be base64url strings")
    return {key: str(jwk[key]) for key in REQUIRED_JWK_FIELDS}


def jwks_string(public_keys: list[dict[str, Any]]) -> str:
    if not public_keys or len(public_keys) > 2:
        raise ServiceClientJwtError("Service clients accept one or two registered public keys")
    normalized = [normalize_public_jwk(item) for item in public_keys]
    kids = [item["kid"] for item in normalized]
    if len(set(kids)) != len(kids):
        raise ServiceClientJwtError("Overlapping service keys require distinct kid values")
    return json.dumps({"keys": normalized}, separators=(",", ":"), sort_keys=True)


def merge_client_auth(client: dict[str, Any], public_keys: list[dict[str, Any]]) -> dict[str, Any]:
    updated = dict(client)
    updated["clientAuthenticatorType"] = CLIENT_AUTHENTICATOR
    updated["publicClient"] = False
    attributes = dict(updated.get("attributes") or {})
    attributes.update(auth_attributes())
    attributes["jwks.string"] = jwks_string(public_keys)
    updated["attributes"] = attributes
    for secret_field in ("secret", "clientSecret"):
        updated.pop(secret_field, None)
    return updated


def key_related_patch(observed: dict[str, Any], public_keys: list[dict[str, Any]]) -> dict[str, Any]:
    """Return only the fields the reconciler should change on an existing client."""
    desired = merge_client_auth(observed, public_keys)
    patch: dict[str, Any] = {}
    if observed.get("publicClient") != desired["publicClient"]:
        patch["publicClient"] = desired["publicClient"]
    if observed.get("clientAuthenticatorType") != desired["clientAuthenticatorType"]:
        patch["clientAuthenticatorType"] = desired["clientAuthenticatorType"]
    wanted_attrs = desired["attributes"]
    current_attrs = observed.get("attributes") or {}
    attr_patch = {
        key: value for key, value in wanted_attrs.items() if current_attrs.get(key) != value
    }
    if attr_patch:
        patch["attributes"] = {**current_attrs, **attr_patch}
    return patch

def review_registration(service: dict[str, str], public_keys: list[dict[str, Any]]) -> dict[str, Any]:
    """Translate one TEST review declaration to client and optional scope representations."""
    assignments = (
        ("ai-service", "AI_SERVICE_PRIVATE_KEY", "plane", "plane.ai"),
        ("aiuditor", "AIUDITOR_PRIVATE_KEY", "verification", "verification.status"),
    )
    if not any(service == dict(name=name, clientId=f"svc-{name}", keySetting=setting,
                               audience=audience, scope=scope)
               for name, setting, audience, scope in assignments):
        raise ServiceClientJwtError("Unexpected TEST review assignment")

    protocol = "openid-connect"
    client = merge_client_auth({
        "clientId": service["clientId"], "protocol": protocol,
        "serviceAccountsEnabled": True, "fullScopeAllowed": False,
        "standardFlowEnabled": False, "implicitFlowEnabled": False,
        "directAccessGrantsEnabled": False, "bearerOnly": False,
        "defaultClientScopes": ["basic"], "optionalClientScopes": [service["scope"]],
        "attributes": {"oauth2.device.authorization.grant.enabled": "false",
                       "standard.token.exchange.enabled": "false"},
        "protocolMappers": [{
            "name": "account_type", "protocol": protocol,
            "protocolMapper": "oidc-hardcoded-claim-mapper",
            "config": {"claim.name": "account_type", "claim.value": "service",
                       "jsonType.label": "String", "access.token.claim": "true",
                       "id.token.claim": "false", "userinfo.token.claim": "false"},
        }],
    }, public_keys)
    scope = {
        "name": service["scope"], "protocol": protocol,
        "attributes": {"include.in.token.scope": "true"},
        "protocolMappers": [{
            "name": service["audience"], "protocol": protocol,
            "protocolMapper": "oidc-audience-mapper",
            "config": {"included.custom.audience": service["audience"],
                       "access.token.claim": "true", "id.token.claim": "false"},
        }],
    }
    return {"clientScope": scope, "client": client}
