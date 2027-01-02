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
        self.client_scopes = {
            "basic": {"id": "scope-basic", "name": "basic"},
            "kc-admin-api": {"id": "scope-admin", "name": "kc-admin-api"},
            "service_account": {"id": "scope-sa", "name": "service_account"},
        }
        self.scope_grants: dict[str, dict] = {
            "scope-basic": {"realmMappings": [], "clientMappings": {}},
            "scope-admin": {"realmMappings": [], "clientMappings": {}},
            "scope-sa": {"realmMappings": [], "clientMappings": {}},
        }
        self.scope_mappers: dict[str, list] = {
            "scope-basic": [],
            "scope-admin": [],
            "scope-sa": [],
        }
        self.default_scope_links: dict[str, list[dict]] = {}
        self.scope_puts: list[str] = []
        self.users: dict[str, dict] = {}
        self.mappings: dict[str, list] = {}
        self.realm_mappings: dict[str, list] = {}
        self.scope_mappings: dict[str, list] = {}
        self.scope_inventory: dict[str, dict] = {}
        self.composite: dict[tuple[str, str], list] = {}
        self.realm_composite: dict[str, list] = {}
        self.groups: dict[str, list] = {}

    def get(self, path: str):
        if path == "/client-scopes":
            return list(self.client_scopes.values())
        if path.startswith("/client-scopes/") and path.endswith("/scope-mappings"):
            scope_id = path.split("/")[2]
            return dict(self.scope_grants[scope_id])
        if path.startswith("/client-scopes/") and path.endswith("/protocol-mappers/models"):
            scope_id = path.split("/")[2]
            return list(self.scope_mappers[scope_id])
        if path.endswith("/default-client-scopes"):
            client_id = path.split("/")[2]
            return list(self.default_scope_links.get(client_id, []))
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
            return self.realm_mappings.get(user, []) + self.realm_composite.get(user, [])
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

    def _attach_keycloak_default_scopes(self, client_id: str, payload: dict) -> None:
        linked = self.default_scope_links.setdefault(client_id, [])
        names = {item.get("name") for item in linked}
        for scope_name in payload.get("defaultClientScopes") or []:
            if scope_name not in names and scope_name in self.client_scopes:
                linked.append(dict(self.client_scopes[scope_name]))
                names.add(scope_name)
        if payload.get("serviceAccountsEnabled") and "service_account" not in names:
            linked.append(dict(self.client_scopes["service_account"]))

    def post(self, path: str, payload):
        if path == "/clients":
            created = dict(payload, id="reconciler-id")
            self.clients[created["clientId"]] = created
            self._attach_keycloak_default_scopes("reconciler-id", created)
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
        if path.startswith("/clients/") and path.count("/") == 2:
            client_uuid = path.split("/")[2]
            remove_keys = [key for key, client in self.clients.items() if client["id"] == client_uuid]
            for key in remove_keys:
                del self.clients[key]
            self.default_scope_links.pop(client_uuid, None)
            self.scope_mappings.pop(client_uuid, None)
            self.scope_inventory.pop(client_uuid, None)
            return None
        if path.endswith("/role-mappings/realm"):
            user = path.split("/")[2]
            self.realm_mappings[user] = []
            return None
        raise AssertionError(path)

    def put(self, path: str, payload):
        if "/default-client-scopes/" in path:
            parts = path.split("/")
            client_id = parts[2]
            scope_id = parts[4]
            name = next(
                key for key, item in self.client_scopes.items() if item["id"] == scope_id
            )
            self.scope_puts.append(path)
            linked = self.default_scope_links.setdefault(client_id, [])
            if not any(item.get("id") == scope_id for item in linked):
                linked.append(dict(self.client_scopes[name]))
            return None
        cid = path.split("/")[2]
        for key, client in self.clients.items():
            if client["id"] == cid:
                client.update(payload)
                self.clients[key] = client
                if payload.get("serviceAccountsEnabled"):
                    self._attach_keycloak_default_scopes(cid, client)
        return None


def test_read_public_jwks_accepts_inline_jwk():
    env = {"SPANOPTICON_RECONCILER_PUBLIC_JWKS": json.dumps(_jwk("only"))}
    assert R["read_public_jwks"](env)[0]["kid"] == "only"


def test_apply_creates_private_key_jwt_client_with_manage_clients_only():
    admin = FakeMasterAdmin()
    R["apply"](admin, [_jwk("rotate")])
    client = admin.clients[R["CLIENT_ID"]]
    assert client["clientAuthenticatorType"] == "client-jwt"
    assert {item["name"] for item in admin.default_scope_links["reconciler-id"]} == {
        "basic",
        "kc-admin-api",
        "service_account",
    }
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
        "serviceAccountsEnabled": False,
        "bearerOnly": True,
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


def test_apply_skips_grant_preflight_when_service_account_missing():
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


def test_apply_rejects_mappers_before_enabling_absent_service_account():
    admin = FakeMasterAdmin()
    admin.clients[R["CLIENT_ID"]] = {
        "id": "reconciler-id",
        "clientId": R["CLIENT_ID"],
        "serviceAccountsEnabled": False,
        "protocolMappers": [
            {
                "name": "bad",
                "protocol": "openid-connect",
                "protocolMapper": "oidc-usermodel-realm-role-mapper",
            },
        ],
    }
    try:
        R["apply"](admin, [_jwk("kid")])
        raise AssertionError("expected failure")
    except RuntimeError as err:
        assert "role-emitting protocol mappers" in str(err)
    assert admin.clients[R["CLIENT_ID"]].get("serviceAccountsEnabled") is False


def test_apply_rejects_unsafe_shared_scope_before_linking():
    admin = FakeMasterAdmin()
    admin.scope_mappers["scope-basic"] = [
        {
            "name": "evil",
            "protocol": "openid-connect",
            "protocolMapper": "oidc-hardcoded-role-mapper",
        },
    ]
    try:
        R["apply"](admin, [_jwk("kid")])
        raise AssertionError("expected failure")
    except RuntimeError as err:
        assert "role-emitting protocol mappers" in str(err)
    assert R["CLIENT_ID"] not in admin.clients


def test_apply_discards_fresh_client_after_timeout():
    class Admin(FakeMasterAdmin):
        def post(self, path: str, payload):
            if path == "/clients":
                return super().post(path, payload)
            raise TimeoutError("request timed out")

    admin = Admin()
    try:
        R["apply"](admin, [_jwk("kid")])
        raise AssertionError("expected failure")
    except TimeoutError as err:
        assert "timed out" in str(err)
    assert R["CLIENT_ID"] not in admin.clients


def test_apply_discards_fresh_client_after_connection_error():
    class Admin(FakeMasterAdmin):
        def post(self, path: str, payload):
            if path == "/clients":
                return super().post(path, payload)
            raise ConnectionError("connection reset")

    admin = Admin()
    try:
        R["apply"](admin, [_jwk("kid")])
        raise AssertionError("expected failure")
    except ConnectionError as err:
        assert "connection reset" in str(err)
    assert R["CLIENT_ID"] not in admin.clients


def test_apply_reraises_original_error_when_discard_also_fails():
    class Admin(FakeMasterAdmin):
        def post(self, path: str, payload):
            if path == "/clients":
                return super().post(path, payload)
            raise ConnectionError("broken pipe")

        def delete(self, path: str, payload=None):
            if path.startswith("/clients/") and path.count("/") == 2:
                raise OSError("delete refused")
            return super().delete(path, payload)

    admin = Admin()
    try:
        R["apply"](admin, [_jwk("kid")])
        raise AssertionError("expected failure")
    except ConnectionError as err:
        assert "broken pipe" in str(err)
        assert isinstance(err.__cause__, OSError)
        assert "delete refused" in str(err.__cause__)
    assert R["CLIENT_ID"] in admin.clients


def test_apply_discards_fresh_client_when_linked_scope_audit_fails():
    class InheritsUnexpectedScope(FakeMasterAdmin):
        def post(self, path: str, payload):
            super().post(path, payload)
            self.client_scopes["roles"] = {"id": "scope-roles", "name": "roles"}
            self.scope_grants.setdefault("scope-roles", {"realmMappings": [], "clientMappings": {}})
            self.scope_mappers.setdefault("scope-roles", [])
            self.default_scope_links["reconciler-id"].append(dict(self.client_scopes["roles"]))

    admin = InheritsUnexpectedScope()
    try:
        R["apply"](admin, [_jwk("kid")])
        raise AssertionError("expected failure")
    except RuntimeError as err:
        assert "unexpected default client scopes" in str(err)
    assert R["CLIENT_ID"] not in admin.clients


def test_apply_rerun_accepts_keycloak_service_account_scope():
    admin = FakeMasterAdmin()
    R["apply"](admin, [_jwk("one")])
    R["apply"](admin, [_jwk("two")])
    assert {item["name"] for item in admin.default_scope_links["reconciler-id"]} == {
        "basic",
        "kc-admin-api",
        "service_account",
    }
    assert json.loads(admin.clients[R["CLIENT_ID"]]["attributes"]["jwks.string"])["keys"][0]["kid"] == "two"


def test_apply_adopts_existing_client_with_service_account_scope_attached():
    admin = FakeMasterAdmin()
    admin.clients[R["CLIENT_ID"]] = {
        "id": "reconciler-id",
        "clientId": R["CLIENT_ID"],
        "serviceAccountsEnabled": True,
        "clientAuthenticatorType": "client-jwt",
        "attributes": {"jwks.string": json.dumps({"keys": [_jwk("old")]})},
    }
    admin.default_scope_links["reconciler-id"] = [
        dict(admin.client_scopes["basic"]),
        dict(admin.client_scopes["kc-admin-api"]),
        dict(admin.client_scopes["service_account"]),
    ]
    R["apply"](admin, [_jwk("new")])
    assert json.loads(admin.clients[R["CLIENT_ID"]]["attributes"]["jwks.string"])["keys"][0]["kid"] == "new"


def test_apply_links_default_scopes_via_scope_endpoint_not_client_put():
    admin = FakeMasterAdmin()
    admin.clients[R["CLIENT_ID"]] = {
        "id": "reconciler-id",
        "clientId": R["CLIENT_ID"],
        "serviceAccountsEnabled": False,
        "defaultClientScopes": [],
    }
    R["apply"](admin, [_jwk("kid")])
    assert admin.scope_puts == [
        "/clients/reconciler-id/default-client-scopes/scope-basic",
        "/clients/reconciler-id/default-client-scopes/scope-admin",
    ]
    assert "defaultClientScopes" not in admin.clients[R["CLIENT_ID"]] or not admin.clients[R["CLIENT_ID"]][
        "defaultClientScopes"
    ]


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


def test_fresh_reconciler_still_rejects_inherited_roles_after_default_removal():
    admin = FakeMasterAdmin()
    subject = "svc-spanopticon-reconciler"
    admin.realm_mappings[subject] = [{"id": "default-master", "name": "default-roles-master"}]
    admin.realm_composite[subject] = [{"id": "other", "name": "other"}]
    try:
        R["apply"](admin, [_jwk("only")])
        raise AssertionError("expected failure")
    except RuntimeError as err:
        assert "unexpected effective realm roles" in str(err)
    assert admin.realm_mappings[subject] == []
    assert not admin.mappings.get(subject)
    assert R["CLIENT_ID"] not in admin.clients
