#!/usr/bin/env python3
"""Public client ``s3rch-web`` for the s3r.ch static client.

The realm file is the declaration. ``--import-realm`` applies it on first
start only. A live realm is updated by ``ensure_s3rch_web``, which
``configure_idp_brokers.py`` runs. Re-run keeps the same internal id, does
not add a second client, and does not mint a secret.

This client is not a control-plane API caller. It stays out of
``KEYCLOAK_ALLOWED_CLIENT_IDS``. Brokers stay the existing ``microsoft``,
``github``, and ``google`` identity providers.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

_KEYCLOAK_DIR = str(Path(__file__).resolve().parent)
if _KEYCLOAK_DIR not in sys.path:
    sys.path.insert(0, _KEYCLOAK_DIR)

from idp_enterprise import token_claim_mappers

CLIENT_ID = "s3rch-web"
REALM_PATH = Path(__file__).resolve().parent / "import" / "controlplane-realm.json"
PRODUCTION_ORIGINS = ("https://s3r.ch", "https://www.s3r.ch")
WEB_ORIGINS = (*PRODUCTION_ORIGINS, "https://test.s3r.ch")
PAGES = ("/contacts", "/feed", "/feed/squad", "/forum", "/identity/devices", "/media")
SIGN_IN_PATHS = ("/", *(path + suffix for path in PAGES for suffix in ("", "/")))
REDIRECT_URIS = tuple(origin + path for origin in WEB_ORIGINS for path in SIGN_IN_PATHS)

# openid is requested by s3r.ch. These defaults are what that request means.
# No roles scope: this client does not call the control plane.
DEFAULT_CLIENT_SCOPES = (
    "basic",
    "email",
    "profile",
    "acr",
)
OPTIONAL_CLIENT_SCOPES: tuple[str, ...] = ()

DECLARED_ATTRIBUTES = {
    "pkce.code.challenge.method": "S256",
}
OTP_LABEL_ATTRIBUTES = {
    f"startup.otp.label.{urlparse(uri).hostname}" for uri in REDIRECT_URIS
    if uri.startswith("https://")
}

CLEARED_ATTRIBUTES = (
    "client.offline.session.idle.timeout",
    "client.offline.session.max.lifespan",
    "access.token.lifespan",
    "oauth2.device.authorization.grant.enabled",
)


class S3rchClientError(RuntimeError):
    """The declared client cannot be applied. The message has no secret."""


def load_realm() -> dict[str, Any]:
    return json.loads(REALM_PATH.read_text(encoding="utf-8"))


def declared_client(realm: dict[str, Any] | None = None) -> dict[str, Any]:
    realm = load_realm() if realm is None else realm
    matches = [item for item in realm.get("clients") or [] if item.get("clientId") == CLIENT_ID]
    if len(matches) != 1:
        raise S3rchClientError(f"{CLIENT_ID} must appear once in the realm import")
    return matches[0]


ENROLLMENT_AUDIENCE = {
    "name": "s3rch-sea-enrollment",
    "protocol": "openid-connect",
    "protocolMapper": "oidc-audience-mapper",
    "consentRequired": False,
    "config": {
        "included.custom.audience": "s3rch-sea-enrollment",
        "id.token.claim": "false",
        "access.token.claim": "true"
    }
}

SEA_CLAIMS_MAPPER = {
    "name": "s3rch-sea-claims",
    "protocol": "openid-connect",
    "protocolMapper": "hyperme-s3rch-sea-claims",
    "consentRequired": False,
    "config": {
        "id.token.claim": "true",
        "access.token.claim": "true",
        "userinfo.token.claim": "false",
        "introspection.token.claim": "false",
    },
}


def declared_protocol_mappers(realm: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    """Broker claims and issuer-resolved SEA keys. No portal groups mapper."""
    del realm
    return [*token_claim_mappers(), ENROLLMENT_AUDIENCE, SEA_CLAIMS_MAPPER]


def valid_otp_label(key: str, value: Any) -> bool:
    return (
        key in OTP_LABEL_ATTRIBUTES
        and isinstance(value, str)
        and bool(value.strip())
        and all(not (c in ":/" or ord(c) < 32 or 127 <= ord(c) <= 159) for c in value)
    )


def validate_declared_client(client: dict[str, Any], realm: dict[str, Any] | None = None) -> None:
    """Fail closed if the realm file drifts from the s3r.ch static client contract."""
    if client.get("clientId") != CLIENT_ID:
        raise S3rchClientError(f"clientId must be {CLIENT_ID}")
    if client.get("publicClient") is not True:
        raise S3rchClientError(f"{CLIENT_ID} must be a public client")
    if client.get("secret"):
        raise S3rchClientError(f"{CLIENT_ID} must not have a client secret")
    if client.get("standardFlowEnabled") is not True:
        raise S3rchClientError(f"{CLIENT_ID} must enable the standard flow")
    if client.get("implicitFlowEnabled") is not False:
        raise S3rchClientError(f"{CLIENT_ID} must disable the implicit flow")
    if client.get("directAccessGrantsEnabled") is not False:
        raise S3rchClientError(f"{CLIENT_ID} must disable direct access grants")
    if client.get("serviceAccountsEnabled") is not False:
        raise S3rchClientError(f"{CLIENT_ID} must not enable a service account")
    if client.get("fullScopeAllowed") is not False:
        raise S3rchClientError(f"{CLIENT_ID} must not allow undeclared scopes")
    attrs = client.get("attributes") or {}
    if {key: value for key, value in attrs.items()
            if not valid_otp_label(key, value)} != DECLARED_ATTRIBUTES:
        raise S3rchClientError(f"{CLIENT_ID} attributes must be the declared set")
    if client.get("redirectUris") != list(REDIRECT_URIS):
        raise S3rchClientError(f"{CLIENT_ID} requires the exact static sign-in pages")
    if client.get("webOrigins") != list(WEB_ORIGINS):
        raise S3rchClientError(f"{CLIENT_ID} requires the exact static site origins")
    default_scopes = list(client.get("defaultClientScopes") or [])
    optional_scopes = list(client.get("optionalClientScopes") or [])
    if "offline_access" in default_scopes or "offline_access" in optional_scopes:
        raise S3rchClientError(f"{CLIENT_ID} must not offer offline_access")
    if "roles" in default_scopes or "roles" in optional_scopes:
        raise S3rchClientError(f"{CLIENT_ID} must not request realm roles")
    if list(DEFAULT_CLIENT_SCOPES) != default_scopes:
        raise S3rchClientError(f"{CLIENT_ID} default client scopes drifted")
    if list(OPTIONAL_CLIENT_SCOPES) != optional_scopes:
        raise S3rchClientError(f"{CLIENT_ID} optional client scopes drifted")
    if client.get("protocolMappers") != declared_protocol_mappers(realm):
        raise S3rchClientError(
            f"{CLIENT_ID} protocol mappers must match the declared broker and SEA claims"
        )
    names = [item.get("name") for item in client.get("protocolMappers") or []]
    if "groups" in names:
        raise S3rchClientError(f"{CLIENT_ID} must not copy the portal groups mapper")


def upsert_payload(declared: dict[str, Any], existing: dict[str, Any] | None) -> dict[str, Any]:
    """Representation for create or update. Preserves the Keycloak id.

    Keep administrator-managed OTP labels for approved HTTPS callbacks.
    Clear other undeclared attributes, including session and device grants.
    """
    payload = json.loads(json.dumps(declared))
    payload.pop("secret", None)
    payload.pop("id", None)
    attrs = dict(payload.get("attributes") or {})
    if existing:
        if not existing.get("id"):
            raise S3rchClientError(f"{CLIENT_ID} update is missing the Keycloak id")
        payload["id"] = existing["id"]
        for key, value in (existing.get("attributes") or {}).items():
            if key not in attrs:
                attrs[key] = value if valid_otp_label(key, value) else None
    for key in CLEARED_ATTRIBUTES:
        attrs[key] = None
    payload["attributes"] = attrs
    payload["publicClient"] = True
    payload["standardFlowEnabled"] = True
    payload["implicitFlowEnabled"] = False
    payload["directAccessGrantsEnabled"] = False
    payload["serviceAccountsEnabled"] = False
    payload["fullScopeAllowed"] = False
    payload["redirectUris"] = list(REDIRECT_URIS)
    payload["webOrigins"] = list(WEB_ORIGINS)
    payload["defaultClientScopes"] = list(DEFAULT_CLIENT_SCOPES)
    payload["optionalClientScopes"] = list(OPTIONAL_CLIENT_SCOPES)
    payload.pop("secret", None)
    return payload


def undeclared_scope_ids(
    assigned: list[dict[str, Any]],
    desired_names: tuple[str, ...] | list[str],
) -> list[str]:
    desired = set(desired_names)
    return [
        str(item["id"])
        for item in assigned
        if isinstance(item, dict) and item.get("id") and item.get("name") not in desired
    ]


def missing_scope_ids(
    assigned: list[dict[str, Any]],
    desired_names: tuple[str, ...] | list[str],
    catalog_by_name: dict[str, str],
) -> list[str]:
    present = {
        str(item.get("name"))
        for item in assigned
        if isinstance(item, dict) and item.get("name")
    }
    missing: list[str] = []
    for name in desired_names:
        if name == "offline_access" or name in present:
            continue
        scope_id = catalog_by_name.get(name)
        if scope_id:
            missing.append(scope_id)
    return missing


def _as_dicts(body: Any) -> list[dict[str, Any]]:
    if not isinstance(body, list):
        return []
    return [item for item in body if isinstance(item, dict)]


def _find_client(admin: Any) -> dict[str, Any] | None:
    found = _as_dicts(admin.get(f"/clients?clientId={CLIENT_ID}"))
    matches = [item for item in found if item.get("clientId") == CLIENT_ID]
    if len(matches) > 1:
        raise S3rchClientError(f"{CLIENT_ID} is duplicated in the realm")
    return matches[0] if matches else None


def _sync_scope_bucket(
    admin: Any,
    client_uuid: str,
    *,
    bucket: str,
    desired: tuple[str, ...] | list[str],
    catalog_by_name: dict[str, str],
) -> None:
    assigned = _as_dicts(admin.get(f"/clients/{client_uuid}/{bucket}"))
    for scope_id in undeclared_scope_ids(assigned, desired):
        admin.delete(f"/clients/{client_uuid}/{bucket}/{scope_id}")
    for scope_id in missing_scope_ids(assigned, desired, catalog_by_name):
        admin.put(f"/clients/{client_uuid}/{bucket}/{scope_id}", None)


def _mapper_identity(spec: dict[str, Any]) -> tuple[Any, ...]:
    return (
        spec.get("protocol"),
        spec.get("protocolMapper"),
        spec.get("consentRequired"),
        json.dumps(spec.get("config") or {}, sort_keys=True),
    )


def _sync_protocol_mappers(
    admin: Any,
    client_uuid: str,
    declared_mappers: list[dict[str, Any]],
) -> None:
    """Declared mappers only. A name that is not declared is deleted."""
    current = _as_dicts(admin.get(f"/clients/{client_uuid}/protocol-mappers/models"))
    declared_by_name = {
        str(item["name"]): item
        for item in declared_mappers
        if item.get("name")
    }
    kept: dict[str, dict[str, Any]] = {}
    for item in current:
        name = str(item.get("name") or "")
        mapper_id = item.get("id")
        if not mapper_id or name not in declared_by_name or name in kept:
            if mapper_id:
                admin.delete(
                    f"/clients/{client_uuid}/protocol-mappers/models/{mapper_id}"
                )
            continue
        kept[name] = item
    for name, spec in declared_by_name.items():
        existing = kept.get(name)
        if existing is None:
            admin.post(f"/clients/{client_uuid}/protocol-mappers/models", spec)
            continue
        if _mapper_identity(existing) == _mapper_identity(spec):
            continue
        updated = dict(spec)
        updated["id"] = existing["id"]
        admin.put(
            f"/clients/{client_uuid}/protocol-mappers/models/{existing['id']}",
            updated,
        )


def ensure_s3rch_web(admin: Any, realm: dict[str, Any] | None = None) -> None:
    """Create or update the one s3r.ch client. Does not touch other clients or IdPs."""
    source = load_realm() if realm is None else realm
    declared = declared_client(source)
    validate_declared_client(declared, source)
    existing = _find_client(admin)
    payload = upsert_payload(declared, existing)
    if existing is None:
        admin.post("/clients", payload)
        created = _find_client(admin)
        if created is None or not created.get("id"):
            raise S3rchClientError(f"{CLIENT_ID} was not created")
        client_uuid = str(created["id"])
        print(f"  {CLIENT_ID} client created")
    else:
        client_uuid = str(existing["id"])
        admin.put(f"/clients/{client_uuid}", payload)
        print(f"  {CLIENT_ID} client updated")

    catalog = {
        str(item["name"]): str(item["id"])
        for item in _as_dicts(admin.get("/client-scopes"))
        if item.get("name") and item.get("id") and item.get("name") != "offline_access"
    }
    _sync_scope_bucket(
        admin,
        client_uuid,
        bucket="default-client-scopes",
        desired=list(declared.get("defaultClientScopes") or []),
        catalog_by_name=catalog,
    )
    _sync_scope_bucket(
        admin,
        client_uuid,
        bucket="optional-client-scopes",
        desired=list(declared.get("optionalClientScopes") or []),
        catalog_by_name=catalog,
    )
    _sync_protocol_mappers(
        admin,
        client_uuid,
        declared_protocol_mappers(source),
    )
