import json
import runpy
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "keycloak"
R = runpy.run_path(str(ROOT / "reconciler_admin.py"))
S = runpy.run_path(str(ROOT / "service_client_jwt.py"))


def _jwk(kid: str) -> dict:
    return {"kty": "EC", "crv": "P-384", "kid": kid, "alg": "ES384", "use": "sig", "x": "ax", "y": "by"}


class FakeMasterAdmin:
    def __init__(self) -> None:
        self.clients: dict[str, dict] = {
            "controlplane-realm": {"id": "realm-client", "clientId": "controlplane-realm"},
        }
        self.roles = {"realm-client": {"manage-clients": {"id": "role-manage", "name": "manage-clients"}}}
        self.users: dict[str, dict] = {}
        self.mappings: dict[str, list] = {}
        self.realm_mappings: dict[str, list] = {}
        self.scope_mappings: dict[str, list] = {}
        self.scope_inventory: dict[str, dict] = {}
        self.composite: dict[tuple[str, str], list] = {}
        self.realm_composite: dict[str, list] = {}
        self.groups: dict[str, list] = {}

    def get(self, path: str):
        if path.startswith("/clients/") and path.count("/") == 2:
            cid = path.split("/")[2]
            client = next(c for c in self.clients.values() if c["id"] == cid)
            return dict(client)
        if path.startswith("/clients?clientId="):
            name = path.split("=", 1)[1]
            matches = [c for c in self.clients.values() if c["clientId"] == name]
            return matches
        if path.startswith("/clients/") and path.endswith("/roles/manage-clients/composites"):
            return []
        if path.startswith("/clients/") and path.endswith("/roles/manage-clients"):
            cid = path.split("/")[2]
            role = dict(self.roles[cid]["manage-clients"])
            return role
        if "/service-account-user" in path:
            cid = path.split("/")[2]
            client = next(c for c in self.clients.values() if c["id"] == cid)
            if not client.get("serviceAccountsEnabled"):
                raise R["ReconcilerAdminError"]("service account unavailable", http_status=400)
            user_id = "svc-" + client["clientId"]
            self.users.setdefault(user_id, {"id": user_id})
            return self.users[user_id]
        if path.endswith("/scope-mappings") and "/scope-mappings/clients/" not in path:
            client_id = path.split("/")[2]
            if client_id in self.scope_inventory:
                return self.scope_inventory[client_id]
            inventory = {"realmMappings": []}
            if self.scope_mappings.get(client_id):
                inventory["clientMappings"] = {
                    "controlplane-realm": {
                        "id": "realm-client",
                        "client": "controlplane-realm",
                        "mappings": self.scope_mappings[client_id],
                    }
                }
            return inventory
        if path.endswith("/groups"):
            user = path.split("/")[2]
            return self.groups.setdefault(user, [])
        if path.endswith("/role-mappings/realm/composite"):
            user = path.split("/")[2]
            return self.realm_composite.setdefault(user, [])
        if path.endswith("/composite"):
            parts = path.split("/")
            user = parts[2]
            client_uuid = parts[5]
            return self.composite.setdefault((user, client_uuid), [])
        if path.endswith("/scope-mappings/clients/realm-client"):
            client_id = path.split("/")[2]
            return self.scope_mappings.setdefault(client_id, [])
        if "/role-mappings" in path:
            if path.endswith("/role-mappings/realm"):
                user = path.split("/")[2]
                return self.realm_mappings.setdefault(user, [])
            if path.endswith("/role-mappings"):
                user = path.split("/")[2]
                body: dict = {"realmMappings": self.realm_mappings.get(user, [])}
                if user in self.mappings:
                    body["clientMappings"] = {
                        "controlplane-realm": {
                            "id": "realm-client",
                            "client": "controlplane-realm",
                            "mappings": self.mappings[user],
                        }
                    }
                return body
            user = path.split("/")[2]
            return self.mappings.setdefault(user, [])
        raise AssertionError(path)

    def post(self, path: str, payload):
        if path == "/clients":
            created = dict(payload, id="reconciler-id")
            self.clients[created["clientId"]] = created
            return None
        if "/role-mappings/clients/" in path:
            user = path.split("/")[2]
            self.mappings[user] = list(payload)
            return None
        if path.endswith("/scope-mappings/clients/realm-client"):
            client_id = path.split("/")[2]
            self.scope_mappings[client_id] = list(payload)
            return None
        raise AssertionError(path)

    def delete(self, path: str, payload=None):
        if path.endswith("/role-mappings/realm"):
            user = path.split("/")[2]
            self.realm_mappings[user] = []
            return None
        raise AssertionError(path)

    def put(self, path: str, payload):
        cid = path.split("/")[2]
        for key, client in self.clients.items():
            if client["id"] == cid:
                client.update(payload)
                self.clients[key] = client
        return None


def test_read_public_jwks_accepts_inline_jwk():
    env = {"SPANOPTICON_RECONCILER_PUBLIC_JWKS": json.dumps(_jwk("only"))}
    assert R["read_public_jwks"](env)[0]["kid"] == "only"


def test_apply_creates_private_key_jwt_client_with_manage_clients_only():
    admin = FakeMasterAdmin()
    R["apply"](admin, [_jwk("rotate")])
    client = admin.clients[R["CLIENT_ID"]]
    assert client["clientAuthenticatorType"] == "client-jwt"
    assert json.loads(client["attributes"]["jwks.string"])["keys"][0]["kid"] == "rotate"
    assert admin.mappings["svc-spanopticon-reconciler"] == [
        {"id": "role-manage", "name": "manage-clients"},
    ]
    assert admin.scope_mappings["reconciler-id"] == [
        {"id": "role-manage", "name": "manage-clients"},
    ]


def test_apply_propagates_service_account_lookup_failures():
    class Admin(FakeMasterAdmin):
        def get(self, path: str):
            if "/service-account-user" in path:
                raise R["ReconcilerAdminError"]("temporary failure", http_status=503)
            return super().get(path)

    admin = Admin()
    admin.clients[R["CLIENT_ID"]] = {
        "id": "reconciler-id",
        "clientId": R["CLIENT_ID"],
        "serviceAccountsEnabled": True,
    }
    try:
        R["apply"](admin, [_jwk("kid")])
        raise AssertionError("expected failure")
    except R["ReconcilerAdminError"] as err:
        assert err.http_status == 503


def test_apply_preflight_rejects_role_emitting_mappers():
    admin = FakeMasterAdmin()
    admin.clients[R["CLIENT_ID"]] = {
        "id": "reconciler-id",
        "clientId": R["CLIENT_ID"],
        "serviceAccountsEnabled": True,
        "protocolMappers": [
            {"name": "extra-roles", "protocol": "openid-connect", "protocolMapper": "oidc-hardcoded-role-mapper"},
        ],
    }
    try:
        R["apply"](admin, [_jwk("kid")])
        raise AssertionError("expected failure")
    except RuntimeError as err:
        assert "role-emitting protocol mappers" in str(err)


def test_apply_preflight_rejects_privileged_realm_roles():
    admin = FakeMasterAdmin()
    admin.clients[R["CLIENT_ID"]] = {
        "id": "reconciler-id",
        "clientId": R["CLIENT_ID"],
        "serviceAccountsEnabled": True,
    }
    admin.realm_mappings["svc-spanopticon-reconciler"] = [{"id": "admin", "name": "admin"}]
    try:
        R["apply"](admin, [_jwk("kid")])
        raise AssertionError("expected failure")
    except RuntimeError as err:
        assert "unexpected realm roles" in str(err)


def test_apply_clears_bearer_only_on_existing_client():
    admin = FakeMasterAdmin()
    admin.clients[R["CLIENT_ID"]] = {
        "id": "reconciler-id",
        "clientId": R["CLIENT_ID"],
        "bearerOnly": True,
        "serviceAccountsEnabled": False,
        "clientAuthenticatorType": "client-secret",
    }
    R["apply"](admin, [_jwk("kid")])
    assert admin.clients[R["CLIENT_ID"]]["bearerOnly"] is False


def test_apply_skips_preflight_when_service_account_missing():
    admin = FakeMasterAdmin()
    admin.clients[R["CLIENT_ID"]] = {
        "id": "reconciler-id",
        "clientId": R["CLIENT_ID"],
        "serviceAccountsEnabled": False,
        "clientAuthenticatorType": "client-secret",
    }
    R["apply"](admin, [_jwk("kid")])
    client = admin.clients[R["CLIENT_ID"]]
    assert client["serviceAccountsEnabled"] is True
    assert client["clientAuthenticatorType"] == "client-jwt"


def test_apply_preflights_excess_composite_grants_before_patch():
    admin = FakeMasterAdmin()
    admin.clients[R["CLIENT_ID"]] = {
        "id": "reconciler-id",
        "clientId": R["CLIENT_ID"],
        "serviceAccountsEnabled": True,
        "clientAuthenticatorType": "client-secret",
    }
    admin.mappings["svc-spanopticon-reconciler"] = [{"id": "role-manage", "name": "manage-clients"}]
    admin.composite[("svc-spanopticon-reconciler", "realm-client")] = [
        {"name": "manage-realm", "containerId": "other-client", "clientRole": True},
    ]
    try:
        R["apply"](admin, [_jwk("kid")])
        raise AssertionError("expected failure")
    except RuntimeError as err:
        assert "unexpected client containers" in str(err)


def test_apply_preflights_excess_grants_before_patch():
    admin = FakeMasterAdmin()
    admin.clients[R["CLIENT_ID"]] = {
        "id": "reconciler-id",
        "clientId": R["CLIENT_ID"],
        "serviceAccountsEnabled": True,
        "clientAuthenticatorType": "client-secret",
    }
    admin.mappings["svc-spanopticon-reconciler"] = [
        {"id": "role-manage", "name": "manage-clients"},
        {"id": "extra-role", "name": "manage-realm"},
    ]
    try:
        R["apply"](admin, [_jwk("kid")])
        raise AssertionError("expected failure")
    except RuntimeError as err:
        assert "unexpected master-realm admin roles" in str(err)
    assert "jwks.string" not in str(admin.clients[R["CLIENT_ID"]].get("attributes", {}))


def test_apply_strips_default_master_realm_role_from_service_account():
    admin = FakeMasterAdmin()
    admin.realm_mappings["svc-spanopticon-reconciler"] = [{"id": "default-master", "name": "default-roles-master"}]
    R["apply"](admin, [_jwk("only")])
    assert admin.realm_mappings["svc-spanopticon-reconciler"] == []


def test_provision_disabled_without_flag():
    assert not R["provision_enabled"]({})
    assert R["provision_enabled"]({"SPANOPTICON_RECONCILER_ADMIN_PROVISION": "true"})