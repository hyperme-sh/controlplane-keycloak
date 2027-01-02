"""Master-realm reconciler admin credential for private-network Keycloak client management.

Creates or updates the bootstrap client with private_key_jwt authentication and a
single manage-clients grant on controlplane through the master controlplane-realm
client. Intended for TEST keycloak-start.sh and parity checks with PortalStartup.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any
from urllib.parse import quote

_KEYCLOAK_DIR = str(Path(__file__).resolve().parent)
if _KEYCLOAK_DIR not in sys.path:
    sys.path.insert(0, _KEYCLOAK_DIR)

from admin_endpoint import admin_endpoint
from service_client_jwt import ServiceClientJwtError, auth_attributes, jwks_string, normalize_public_jwk

CLIENT_ID = "spanopticon-reconciler"
TARGET_REALM = "controlplane"
MASTER_REALM = "master"
REALM_CLIENT_SUFFIX = "-realm"
MANAGE_CLIENTS = "manage-clients"
DEFAULT_SCOPES = ("basic", "kc-admin-api")
ALLOWED_DEFAULT_SCOPES = frozenset({*DEFAULT_SCOPES, "service_account"})
ROLE_MAPPER_PROVIDERS = frozenset(
    {
        "oidc-hardcoded-role-mapper",
        "oidc-usermodel-realm-role-mapper",
        "oidc-usermodel-client-role-mapper",
    }
)


class ReconcilerAdminError(RuntimeError):
    """Provisioning failed; diagnostics never include private key material."""

    def __init__(self, message: str, *, http_status: int | None = None) -> None:
        super().__init__(message)
        self.http_status = http_status


class MasterAdmin:
    def __init__(self, base: str, token: str) -> None:
        self.token = token
        self.root = base.rstrip("/") + "/admin/realms/" + MASTER_REALM

    def get(self, path: str) -> Any:
        return _json("GET", self.root + path, token=self.token)

    def post(self, path: str, payload: Any) -> Any:
        return _json("POST", self.root + path, token=self.token, payload=payload)

    def put(self, path: str, payload: Any) -> Any:
        return _json("PUT", self.root + path, token=self.token, payload=payload)

    def delete(self, path: str, payload: Any | None = None) -> Any:
        return _json("DELETE", self.root + path, token=self.token, payload=payload)


def _json(method: str, url: str, *, token: str, payload: Any = None, form: dict[str, str] | None = None) -> Any:
    headers: dict[str, str] = {}
    if token:
        headers["Authorization"] = "Bearer " + token
    data: bytes | None = None
    if form is not None:
        data = urllib.parse.urlencode(form).encode()
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    elif payload is not None:
        data = json.dumps(payload).encode()
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            raw = response.read()
            return json.loads(raw) if raw else None
    except urllib.error.HTTPError as err:
        raise ReconcilerAdminError(f"{method} {url} failed: HTTP {err.code}", http_status=err.code) from None


def _admin_token(base: str, username: str, password: str) -> str:
    body = _json(
        "POST",
        base.rstrip("/") + "/realms/master/protocol/openid-connect/token",
        token="",
        form={
            "grant_type": "password",
            "client_id": "admin-cli",
            "username": username,
            "password": password,
        },
    )
    token = body.get("access_token") if isinstance(body, dict) else None
    if not isinstance(token, str) or not token:
        raise ReconcilerAdminError("Bootstrap admin token unavailable")
    return token


def read_public_jwks(env: dict[str, str] | None = None) -> list[dict[str, Any]]:
    env = os.environ if env is None else env
    raw = env.get("SPANOPTICON_RECONCILER_PUBLIC_JWKS", "").strip()
    if not raw:
        path = env.get("SPANOPTICON_RECONCILER_PUBLIC_JWKS_FILE", "").strip()
        if not path:
            raise ReconcilerAdminError("Missing SPANOPTICON_RECONCILER_PUBLIC_JWKS or SPANOPTICON_RECONCILER_PUBLIC_JWKS_FILE")
        try:
            raw = Path(path).read_text(encoding="utf-8").strip()
        except OSError as err:
            raise ReconcilerAdminError("SPANOPTICON_RECONCILER_PUBLIC_JWKS_FILE is not readable") from err
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as err:
        raise ReconcilerAdminError("SPANOPTICON_RECONCILER_PUBLIC_JWKS must be JSON") from err
    if isinstance(parsed, dict) and isinstance(parsed.get("keys"), list):
        keys = parsed["keys"]
    elif isinstance(parsed, dict) and parsed.get("kty") == "EC":
        keys = [parsed]
    elif isinstance(parsed, list):
        keys = parsed
    else:
        raise ReconcilerAdminError("Reconciler public JWKS must be a JWK, JWKS object, or JWK list")
    if not keys or len(keys) > 2:
        raise ReconcilerAdminError("Reconciler admin accepts one or two ES384 public keys")
    return [normalize_public_jwk(item) for item in keys]


def client_spec(public_keys: list[dict[str, Any]], *, client_id: str = CLIENT_ID) -> dict[str, Any]:
    return {
        "clientId": client_id,
        "name": client_id,
        "protocol": "openid-connect",
        "enabled": True,
        "publicClient": False,
        "clientAuthenticatorType": "client-jwt",
        "bearerOnly": False,
        "consentRequired": False,
        "standardFlowEnabled": False,
        "implicitFlowEnabled": False,
        "directAccessGrantsEnabled": False,
        "serviceAccountsEnabled": True,
        "fullScopeAllowed": False,
        "authorizationServicesEnabled": False,
        "redirectUris": [],
        "webOrigins": [],
        "defaultClientScopes": list(DEFAULT_SCOPES),
        "optionalClientScopes": [],
        "attributes": {
            **auth_attributes(),
            "jwks.string": jwks_string(public_keys),
            "oauth2.device.authorization.grant.enabled": "false",
            "oidc.ciba.grant.enabled": "false",
            "use.refresh.tokens": "false",
            "client_credentials.use_refresh_token": "false",
        },
    }


def _rows(value: Any) -> list[dict[str, Any]]:
    if not isinstance(value, list):
        raise ReconcilerAdminError("Unexpected Keycloak list response")
    return value


def _client(admin: MasterAdmin, client_id: str) -> dict[str, Any] | None:
    matches = [
        row
        for row in _rows(admin.get("/clients?clientId=" + quote(client_id, safe="")))
        if row.get("clientId") == client_id
    ]
    if len(matches) > 1:
        raise ReconcilerAdminError(f"Ambiguous {client_id} client")
    return matches[0] if matches else None


def _realm_role(admin: MasterAdmin, realm_client_id: str, role_name: str) -> dict[str, Any]:
    client = _client(admin, realm_client_id)
    if client is None or not client.get("id"):
        raise ReconcilerAdminError(f"{realm_client_id} client unavailable in master realm")
    role = admin.get("/clients/" + quote(client["id"], safe="") + "/roles/" + quote(role_name, safe=""))
    if not isinstance(role, dict) or role.get("name") != role_name or not role.get("id"):
        raise ReconcilerAdminError(f"{role_name} role unavailable on {realm_client_id}")
    return role


def _assert_manage_clients_role_shape(admin: MasterAdmin, realm_client_id: str, role: dict[str, Any]) -> None:
    client = _client(admin, realm_client_id)
    assert client and client.get("id")
    if not role.get("composite"):
        return
    composites = _rows(
        admin.get(
            "/clients/"
            + quote(client["id"], safe="")
            + "/roles/"
            + quote(MANAGE_CLIENTS, safe="")
            + "/composites"
        )
    )
    if composites:
        raise ReconcilerAdminError("manage-clients must not composite additional roles for reconciler provisioning")


def _manage_clients_role(admin: MasterAdmin, realm_client_id: str) -> dict[str, Any]:
    role = _realm_role(admin, realm_client_id, MANAGE_CLIENTS)
    _assert_manage_clients_role_shape(admin, realm_client_id, role)
    return role


def _service_account_subject_optional(
    admin: MasterAdmin, client_uuid: str, *, client: dict[str, Any] | None = None
) -> str | None:
    if client is not None and not client.get("serviceAccountsEnabled", False):
        return None
    try:
        service = admin.get("/clients/" + quote(client_uuid, safe="") + "/service-account-user")
    except ReconcilerAdminError as err:
        if err.http_status in {400, 404}:
            return None
        raise
    subject = service.get("id") if isinstance(service, dict) else None
    return subject if subject else None


def _service_account_subject(admin: MasterAdmin, client_uuid: str) -> str:
    subject = _service_account_subject_optional(admin, client_uuid)
    if not subject:
        raise ReconcilerAdminError("Reconciler service account unavailable")
    return subject


def _inspect_reconciler_grants(
    admin: MasterAdmin,
    *,
    client_uuid: str,
    subject: str,
    realm_client_id: str,
    realm_client: dict[str, Any],
    role: dict[str, Any],
) -> None:
    wanted = {role["id"]}
    role_path = (
        "/users/"
        + quote(subject, safe="")
        + "/role-mappings/clients/"
        + quote(realm_client["id"], safe="")
    )
    assigned = {item.get("id") for item in _rows(admin.get(role_path))}
    if assigned - wanted:
        raise ReconcilerAdminError("Reconciler client has unexpected master-realm admin roles")
    if _rows(admin.get("/users/" + quote(subject, safe="") + "/groups")):
        raise ReconcilerAdminError("Reconciler service account must not belong to groups")
    scope_path = (
        "/clients/"
        + quote(client_uuid, safe="")
        + "/scope-mappings/clients/"
        + quote(realm_client["id"], safe="")
    )
    scoped = {item.get("id") for item in _rows(admin.get(scope_path))}
    if scoped - wanted:
        raise ReconcilerAdminError("Reconciler client has unexpected master-realm role scopes")
    scope_inventory = admin.get("/clients/" + quote(client_uuid, safe="") + "/scope-mappings")
    if not isinstance(scope_inventory, dict):
        raise ReconcilerAdminError("Reconciler client scope inventory unavailable")
    if _rows(scope_inventory.get("realmMappings", [])):
        raise ReconcilerAdminError("Reconciler client has unexpected realm role scopes")
    scope_clients = scope_inventory.get("clientMappings")
    if scope_clients is None:
        scope_clients = {}
    elif not isinstance(scope_clients, dict):
        raise ReconcilerAdminError("Reconciler client scope inventory unavailable")
    if set(scope_clients) - {realm_client_id}:
        raise ReconcilerAdminError("Reconciler client has role scopes outside controlplane-realm")
    scope_mapping = scope_clients.get(realm_client_id, {})
    scoped_effective = {item.get("id") for item in _rows(scope_mapping.get("mappings", []))}
    if scoped_effective - wanted:
        raise ReconcilerAdminError("Reconciler client has unexpected master-realm role scopes")
    if scoped_effective and scoped_effective != wanted:
        raise ReconcilerAdminError("Reconciler client role scopes differ from manage-clients only")
    inventory = admin.get("/users/" + quote(subject, safe="") + "/role-mappings")
    if not isinstance(inventory, dict):
        raise ReconcilerAdminError("Reconciler role inventory unavailable")
    client_maps = inventory.get("clientMappings")
    if client_maps is None:
        client_maps = {}
    elif not isinstance(client_maps, dict):
        raise ReconcilerAdminError("Reconciler role inventory unavailable")
    if set(client_maps) - {realm_client_id}:
        raise ReconcilerAdminError("Reconciler client has admin roles outside controlplane-realm")
    mapping = client_maps.get(realm_client_id, {})
    effective = {item.get("name") for item in _rows(mapping.get("mappings", []))}
    if effective and effective != {MANAGE_CLIENTS}:
        raise ReconcilerAdminError("Reconciler client effective grants differ from manage-clients only")
    _audit_effective_role_expansion(admin, subject, realm_client_id, realm_client, client_maps)


def _audit_effective_role_expansion(
    admin: MasterAdmin,
    subject: str,
    realm_client_id: str,
    realm_client: dict[str, Any],
    client_maps: dict[str, Any],
) -> None:
    realm_composite = _rows(
        admin.get("/users/" + quote(subject, safe="") + "/role-mappings/realm/composite")
    )
    if realm_composite:
        raise ReconcilerAdminError("Reconciler service account has unexpected effective realm roles")
    realm_uuid = realm_client["id"]
    for client_name, mapping in client_maps.items():
        if not isinstance(mapping, dict) or not mapping.get("id"):
            continue
        client_uuid = mapping["id"]
        composite_path = (
            "/users/"
            + quote(subject, safe="")
            + "/role-mappings/clients/"
            + quote(client_uuid, safe="")
            + "/composite"
        )
        composite = _rows(admin.get(composite_path))
        if client_name != realm_client_id:
            if composite:
                raise ReconcilerAdminError("Reconciler client has admin roles outside controlplane-realm")
            continue
        for item in composite:
            container = item.get("containerId")
            if container not in {realm_uuid, None}:
                raise ReconcilerAdminError("Reconciler effective grants span unexpected client containers")


def _assert_client_mapper_shape(admin: MasterAdmin, client_uuid: str) -> None:
    client = admin.get("/clients/" + quote(client_uuid, safe=""))
    if not isinstance(client, dict):
        raise ReconcilerAdminError("Reconciler client record unavailable")
    mappers = client.get("protocolMappers") or []
    if not isinstance(mappers, list):
        raise ReconcilerAdminError("Reconciler client mapper inventory unavailable")
    for mapper in mappers:
        if not isinstance(mapper, dict):
            raise ReconcilerAdminError("Reconciler client mapper inventory unavailable")
        if mapper.get("protocolMapper") in ROLE_MAPPER_PROVIDERS:
            raise ReconcilerAdminError("Reconciler client has role-emitting protocol mappers")
    defaults = set(client.get("defaultClientScopes") or [])
    if defaults and not defaults.issubset(ALLOWED_DEFAULT_SCOPES):
        raise ReconcilerAdminError("Reconciler client has unexpected default client scopes")
    optional = set(client.get("optionalClientScopes") or [])
    if optional:
        raise ReconcilerAdminError("Reconciler client has unexpected optional client scopes")
    _audit_linked_default_scopes(admin, client_uuid)


def _audit_linked_default_scopes(admin: MasterAdmin, client_uuid: str) -> None:
    client_path = "/clients/" + quote(client_uuid, safe="")
    for item in _rows(admin.get(client_path + "/default-client-scopes")):
        name = item.get("name")
        scope_id = item.get("id")
        if not name or not scope_id:
            raise ReconcilerAdminError("Reconciler client scope linkage unavailable")
        if name not in ALLOWED_DEFAULT_SCOPES:
            raise ReconcilerAdminError("Reconciler client has unexpected default client scopes")
        _assert_client_scope_safe(admin, str(scope_id))


def _preflight_service_account_realm_roles(admin: MasterAdmin, subject: str) -> None:
    realm_role_path = "/users/" + quote(subject, safe="") + "/role-mappings/realm"
    realm_maps = _rows(admin.get(realm_role_path))
    default_name = f"default-roles-{MASTER_REALM}"
    if any(item.get("name") not in {default_name} for item in realm_maps if item.get("name")):
        raise ReconcilerAdminError("Reconciler service account has unexpected realm roles")
    if realm_maps:
        admin.delete(realm_role_path, realm_maps)
        if _rows(admin.get(realm_role_path)):
            raise ReconcilerAdminError("Reconciler service account realm roles could not be cleared")


def _client_scope_ids(admin: MasterAdmin) -> dict[str, str]:
    catalog = _rows(admin.get("/client-scopes"))
    ids: dict[str, str] = {}
    for name in DEFAULT_SCOPES:
        matches = [item for item in catalog if item.get("name") == name]
        if len(matches) != 1 or not matches[0].get("id"):
            raise ReconcilerAdminError(f"Missing client scope {name}")
        ids[name] = str(matches[0]["id"])
    return ids


def _preflight_provision_scopes(admin: MasterAdmin) -> None:
    """Fail before creating a credentialed client if shared scopes are unsafe."""
    for scope_id in _client_scope_ids(admin).values():
        _assert_client_scope_safe(admin, scope_id)
    catalog = _rows(admin.get("/client-scopes"))
    for item in catalog:
        if item.get("name") == "service_account" and item.get("id"):
            _assert_client_scope_safe(admin, str(item["id"]))
            break


def _discard_provisioned_client(admin: MasterAdmin, client_uuid: str) -> None:
    admin.delete("/clients/" + quote(client_uuid, safe=""), None)


def _assert_client_scope_safe(admin: MasterAdmin, scope_id: str) -> None:
    path = "/client-scopes/" + quote(scope_id, safe="")
    grants = admin.get(path + "/scope-mappings")
    if not isinstance(grants, dict):
        raise ReconcilerAdminError("Reconciler client scope grant inventory unavailable")
    if _rows(grants.get("realmMappings", [])):
        raise ReconcilerAdminError("Reconciler client scope has unexpected realm grants")
    client_maps = grants.get("clientMappings")
    if client_maps is None:
        client_maps = {}
    elif not isinstance(client_maps, dict):
        raise ReconcilerAdminError("Reconciler client scope grant inventory unavailable")
    if client_maps:
        raise ReconcilerAdminError("Reconciler client scope has unexpected client grants")
    mappers = _rows(admin.get(path + "/protocol-mappers/models"))
    for mapper in mappers:
        if not isinstance(mapper, dict):
            raise ReconcilerAdminError("Reconciler client scope mapper inventory unavailable")
        if mapper.get("protocolMapper") in ROLE_MAPPER_PROVIDERS:
            raise ReconcilerAdminError("Reconciler client scope has role-emitting protocol mappers")


def _ensure_default_client_scopes(admin: MasterAdmin, client_uuid: str) -> None:
    """Attach default scopes through the linkage API; client PUT ignores scope lists on 26.8."""
    scope_ids = _client_scope_ids(admin)
    client_path = "/clients/" + quote(client_uuid, safe="")
    linked = _rows(admin.get(client_path + "/default-client-scopes"))
    linked_names = {item.get("name") for item in linked}
    for name in DEFAULT_SCOPES:
        if name in linked_names:
            continue
        scope_id = scope_ids[name]
        _assert_client_scope_safe(admin, scope_id)
        admin.put(client_path + "/default-client-scopes/" + quote(scope_id, safe=""), {})


def assert_reconciler_grants_adoptable(
    admin: MasterAdmin, client_uuid: str, realm_client_id: str, *, client: dict[str, Any]
) -> None:
    """Refuse credential rotation when an existing reconciler carries excess grants."""
    _assert_client_mapper_shape(admin, client_uuid)
    subject = _service_account_subject_optional(admin, client_uuid, client=client)
    if subject is None:
        return
    _preflight_service_account_realm_roles(admin, subject)
    realm_client = _client(admin, realm_client_id)
    assert realm_client and realm_client.get("id")
    role = _manage_clients_role(admin, realm_client_id)
    _inspect_reconciler_grants(
        admin,
        client_uuid=client_uuid,
        subject=subject,
        realm_client_id=realm_client_id,
        realm_client=realm_client,
        role=role,
    )


def ensure_service_account_roles(admin: MasterAdmin, client_uuid: str, realm_client_id: str) -> None:
    subject = _service_account_subject(admin, client_uuid)
    # Newly created service accounts inherit default-roles-master. Keycloak
    # includes direct assignments in the effective role inventory.
    _preflight_service_account_realm_roles(admin, subject)
    realm_client = _client(admin, realm_client_id)
    assert realm_client and realm_client.get("id")
    role = _manage_clients_role(admin, realm_client_id)
    _inspect_reconciler_grants(
        admin,
        client_uuid=client_uuid,
        subject=subject,
        realm_client_id=realm_client_id,
        realm_client=realm_client,
        role=role,
    )
    role_path = (
        "/users/"
        + quote(subject, safe="")
        + "/role-mappings/clients/"
        + quote(realm_client["id"], safe="")
    )
    assigned = {item.get("id") for item in _rows(admin.get(role_path))}
    wanted = {role["id"]}
    if assigned != wanted:
        admin.post(role_path, [role])
    scope_path = (
        "/clients/"
        + quote(client_uuid, safe="")
        + "/scope-mappings/clients/"
        + quote(realm_client["id"], safe="")
    )
    scoped = {item.get("id") for item in _rows(admin.get(scope_path))}
    wanted_scope = {role["id"]}
    if scoped != wanted_scope:
        admin.post(scope_path, [role])
    realm_role_path = "/users/" + quote(subject, safe="") + "/role-mappings/realm"
    realm_maps = _rows(admin.get(realm_role_path))
    if realm_maps:
        admin.delete(realm_role_path, realm_maps)
        realm_maps = _rows(admin.get(realm_role_path))
    if realm_maps:
        raise ReconcilerAdminError("Reconciler service account must have no realm roles")
    _inspect_reconciler_grants(
        admin,
        client_uuid=client_uuid,
        subject=subject,
        realm_client_id=realm_client_id,
        realm_client=realm_client,
        role=role,
    )


def apply(admin: MasterAdmin, public_keys: list[dict[str, Any]], *, client_id: str = CLIENT_ID) -> str:
    realm_client_id = TARGET_REALM + REALM_CLIENT_SUFFIX
    if _client(admin, realm_client_id) is None:
        raise ReconcilerAdminError(f"{TARGET_REALM} realm is not registered in master yet")
    _preflight_provision_scopes(admin)
    spec = client_spec(public_keys, client_id=client_id)
    existing = _client(admin, client_id)
    adopted_existing = existing is not None
    created_fresh = False
    client_uuid: str | None = None
    try:
        if not adopted_existing:
            admin.post("/clients", spec)
            created_fresh = True
        existing = _client(admin, client_id)
        if existing is None or not existing.get("id"):
            raise ReconcilerAdminError("Reconciler client creation failed")
        client_uuid = str(existing["id"])
        if adopted_existing:
            assert_reconciler_grants_adoptable(admin, client_uuid, realm_client_id, client=existing)
        patch: dict[str, Any] = {}
        for field in (
            "enabled",
            "publicClient",
            "bearerOnly",
            "consentRequired",
            "clientAuthenticatorType",
            "serviceAccountsEnabled",
            "standardFlowEnabled",
            "implicitFlowEnabled",
            "directAccessGrantsEnabled",
            "fullScopeAllowed",
            "authorizationServicesEnabled",
        ):
            if existing.get(field) != spec[field]:
                patch[field] = spec[field]
        current_attrs = existing.get("attributes") or {}
        desired_attrs = spec["attributes"]
        attrs = {key: value for key, value in desired_attrs.items() if current_attrs.get(key) != value}
        if attrs:
            patch["attributes"] = {**current_attrs, **attrs}
        if patch:
            admin.put("/clients/" + quote(client_uuid, safe=""), {**existing, **patch})
        _ensure_default_client_scopes(admin, client_uuid)
        ensure_service_account_roles(admin, client_uuid, realm_client_id)
        _audit_linked_default_scopes(admin, client_uuid)
        return client_uuid
    except Exception as err:
        if created_fresh:
            discard_uuid = client_uuid
            if discard_uuid is None:
                leftover = _client(admin, client_id)
                discard_uuid = str(leftover["id"]) if leftover and leftover.get("id") else None
            if discard_uuid:
                try:
                    _discard_provisioned_client(admin, discard_uuid)
                except Exception as discard_err:
                    raise err from discard_err
        raise


def provision_enabled(env: dict[str, str] | None = None) -> bool:
    env = os.environ if env is None else env
    return env.get("SPANOPTICON_RECONCILER_ADMIN_PROVISION", "").strip().lower() == "true"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.parse_args()
    if not provision_enabled():
        print(
            "SPANOPTICON_RECONCILER_ADMIN_PROVISION is not true; skipping reconciler admin provisioning",
            file=sys.stderr,
        )
        return 0
    username = os.environ.get("KC_BOOTSTRAP_ADMIN_USERNAME", "").strip()
    password = os.environ.get("KC_BOOTSTRAP_ADMIN_PASSWORD", "").strip()
    if not username or not password:
        print("Missing KC_BOOTSTRAP_ADMIN_USERNAME or KC_BOOTSTRAP_ADMIN_PASSWORD", file=sys.stderr)
        return 1
    try:
        public_keys = read_public_jwks()
        base = admin_endpoint()
        token = _admin_token(base, username, password)
        client_id = os.environ.get("SPANOPTICON_RECONCILER_CLIENT_ID", CLIENT_ID).strip()
        if not client_id:
            raise ReconcilerAdminError("Missing SPANOPTICON_RECONCILER_CLIENT_ID")
        admin = MasterAdmin(base, token)
        apply(admin, public_keys, client_id=client_id)
    except (ReconcilerAdminError, ServiceClientJwtError) as err:
        print(str(err), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())