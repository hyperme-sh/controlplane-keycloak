"""Offline regression coverage for the adopted native authority boundaries."""

import copy
import uuid

import pytest

from test_account_closure_setup import setup


class ReadOnlyAdmin:
    def __init__(self, replies):
        self.replies = replies

    def get(self, path):
        return copy.deepcopy(self.replies[path])

    def __getattr__(self, name):
        raise AssertionError(f"Policy validation attempted a write: {name}")


@pytest.mark.parametrize("name", list(setup.PURPOSES))
def test_credentials_are_disabled_and_separate_from_interactive_authority(name):
    spec = setup.client_spec(name)
    assert spec["enabled"] is False
    assert spec["serviceAccountsEnabled"] is True
    for flag in ("publicClient", "standardFlowEnabled", "implicitFlowEnabled",
                 "directAccessGrantsEnabled", "fullScopeAllowed", "authorizationServicesEnabled"):
        assert spec[flag] is False
    assert spec["redirectUris"] == spec["webOrigins"] == spec["optionalClientScopes"] == []
    if name == setup.RESET:
        assert spec["defaultClientScopes"] == ["basic", "roles", "kc-admin-api"]
        assert setup.PURPOSES[name] == ("manage-users", "view-users")
        assert [mapper["name"] for mapper in spec["protocolMappers"]] == ["account_type"]
        return
    assert spec["defaultClientScopes"] == ["basic", "kc-admin-api"]
    assert all(value == "false" for value in spec["attributes"].values())
    audience = next(m for m in spec["protocolMappers"] if m["name"] == "closure-management-audience")
    assert audience["config"]["included.client.audience"] == "realm-management"
    assert setup.OPERATOR_AUDIENCE == "spanopticon-account-closure"
    assert setup.PURPOSES[name] == (("view-users",) if name == setup.READER else ("manage-users",))


@pytest.fixture
def operator_inventory():
    human, service = str(uuid.uuid4()), str(uuid.uuid4())
    replies = {
        "/users/profile": {"attributes": [{"name": "account_type", "permissions": {
            "view": ["admin"], "edit": ["admin"]}}]},
        "/clients?first=0&max=1000": [{"id": "ai-client", "clientId": "explicit-ai", "serviceAccountsEnabled": True}],
        "/clients/ai-client/service-account-user": {"id": service},
        "/users/" + human: {"id": human, "enabled": True, "attributes": {"account_type": ["human"]}},
        "/users/" + service: {"id": service, "enabled": True, "attributes": {"account_type": ["service"]}},
    }
    return human, service, replies


def test_only_exact_explicit_classified_native_operators_are_selected(operator_inventory):
    human, service, replies = operator_inventory
    assert setup.operators(ReadOnlyAdmin(replies), [human], [service]) == [human, service]
    assert setup.operators(ReadOnlyAdmin({}), [], []) == []


@pytest.mark.parametrize("fault", ["self-edit", "disabled", "wrong-id", "unclassified", "service-as-human", "credential-as-operator", "missing-link"])
def test_invalid_operator_authority_is_refused_without_writes(operator_inventory, fault):
    human, service, replies = operator_inventory
    if fault == "self-edit":
        replies["/users/profile"]["attributes"][0]["permissions"]["edit"] = ["user", "admin"]
    elif fault == "disabled":
        replies["/users/" + human]["enabled"] = False
    elif fault == "wrong-id":
        replies["/users/" + human]["id"] = service
    elif fault == "unclassified":
        replies["/users/" + human]["attributes"] = {}
    elif fault == "service-as-human":
        replies["/clients/ai-client/service-account-user"]["id"] = human
    elif fault == "credential-as-operator":
        replies["/clients?first=0&max=1000"][0]["clientId"] = setup.WORKER
    else:
        replies["/clients?first=0&max=1000"] = []
    with pytest.raises(setup.ClosureSetupError):
        setup.operators(ReadOnlyAdmin(replies), [human], [service])


@pytest.mark.parametrize("via_group", [False, True])
def test_default_role_or_group_cannot_grant_operator_authority(via_group):
    role = {"id": "closure", "name": setup.ROLE, "composite": False, "clientRole": False}
    replies = {
        "/roles?search=account%3Aclose": [role],
        "/roles/account%3Aclose": role,
        "": {"defaultRole": {"id": "default"}},
        "/roles-by-id/default/composites": [] if via_group else [role],
        "/default-groups": [{"id": "group"}],
        "/groups/group/role-mappings/realm/composite": [role],
    }
    with pytest.raises(setup.ClosureSetupError, match="default"):
        setup.ensure_role(ReadOnlyAdmin(replies))


@pytest.mark.parametrize("value", [{}, [None], [{}] * 1000])
def test_incomplete_native_inventory_is_not_treated_as_empty(value):
    with pytest.raises(setup.ClosureSetupError, match="inventory"):
        setup.rows(value)


@pytest.fixture(params=list(setup.PURPOSES))
def credential_inventory(request):
    name = request.param
    subject = str(uuid.uuid4())
    spec = setup.client_spec(name)
    roles = [{"id": item, "name": item, "clientRole": True,
              "containerId": "manager", "composite": item == "view-users"}
             for item in setup.PURPOSES[name]]
    children = [{"id": item, "name": item, "clientRole": True,
                 "containerId": "manager", "composite": False}
                for item in ("query-users", "query-groups")] if "view-users" in setup.PURPOSES[name] else []
    user = {"id": subject, "attributes": {setup.PROTECTED_ATTRIBUTE: ["true"]}}
    base = "/clients/credential"
    grants = "/users/" + subject + "/role-mappings/clients/manager"
    replies = {
        "/clients?clientId=" + name: [{"id": "credential", "clientId": name}],
        base: spec,
        base + "/client-secret": {"value": "x" * 64},
        base + "/default-client-scopes": [{"id": item, "name": item} for item in spec["defaultClientScopes"]],
        base + "/optional-client-scopes": [],
        base + "/protocol-mappers/models": spec["protocolMappers"],
        base + "/service-account-user": user,
        "/users/" + subject: user,
        **{"/clients/manager/roles/" + role["name"]: role for role in roles},
        "/roles-by-id/view-users/composites": children,
        "/roles-by-id/manage-users/composites": [],
        grants: roles,
        grants + "/composite": [*roles, *children],
        base + "/scope-mappings/clients/manager": roles,
        base + "/scope-mappings": {"clientMappings": {
            "realm-management": {"id": "manager", "client": "realm-management", "mappings": roles}}},
    }
    for scope in spec["defaultClientScopes"]:
        path = "/client-scopes/" + scope
        replies[path] = {"id": scope, "name": scope, "protocol": "openid-connect"}
        replies[path + "/scope-mappings"] = {}
        replies[path + "/protocol-mappers/models"] = [
            {"name": label, "protocol": "openid-connect", "protocolMapper": provider,
             "config": {"access.token.claim": "true", **config}}
            for label, (provider, config) in setup.SHARED_MAPPERS[scope].items()]
    return name, subject, grants, replies


def test_existing_credentials_accept_only_their_exact_effective_roles(credential_inventory):
    name, subject, _, replies = credential_inventory
    assert setup.ensure_credential(ReadOnlyAdmin(replies), name, "x" * 64, "manager") == subject


@pytest.mark.parametrize("fault", ["realm-composite", "realm-scope-only", "inherited-grant", "other-client-scope", "malformed-scope", "missing-effective-role"])
def test_existing_credentials_reject_hidden_authority(credential_inventory, fault):
    name, _, grants, replies = credential_inventory
    elevated = {"id": "hidden-admin", "name": "manage-users" if name == setup.READER else "manage-realm", "clientRole": True,
                "containerId": "manager", "composite": False}
    if fault in {"realm-composite", "realm-scope-only"}:
        # The direct mapping is still correct, but a realm composite adds authority.
        replies["/clients/credential/scope-mappings"]["realmMappings"] = [
            {"id": "hidden", "name": "hidden", "composite": True}]
        if fault == "realm-composite":
            replies[grants + "/composite"].append(elevated)
    elif fault == "inherited-grant":
        replies[grants + "/composite"].append(elevated)
    elif fault == "other-client-scope":
        replies["/clients/credential/scope-mappings"]["clientMappings"]["other"] = {
            "id": "other", "client": "other", "mappings": [elevated]}
    elif fault == "malformed-scope":
        replies["/clients/credential/scope-mappings"] = []
    else:
        replies[grants + "/composite"] = []
    with pytest.raises(setup.ClosureSetupError):
        setup.ensure_credential(ReadOnlyAdmin(replies), name, "x" * 64, "manager")

@pytest.mark.parametrize("fault", ["missing-admin", "extra-default", "optional", "extra-grant"])
def test_existing_credentials_reject_scope_and_role_drift(credential_inventory, fault):
    name, _, grants, replies = credential_inventory
    defaults = replies["/clients/credential/default-client-scopes"]
    if fault == "missing-admin":
        defaults.pop()
    elif fault == "extra-default":
        defaults.append({"name": "email"})
    elif fault == "optional":
        replies["/clients/credential/optional-client-scopes"].append({"name": "email"})
    else:
        replies[grants] = [*replies[grants], {"id": "realm-admin"}]
    with pytest.raises(setup.ClosureSetupError):
        setup.ensure_credential(ReadOnlyAdmin(replies), name, "x" * 64, "manager")

@pytest.mark.parametrize("fault", ["grant", "extra-mapper", "changed-mapper"])
def test_shared_scope_authority_is_checked(credential_inventory, fault):
    name, _, _, replies = credential_inventory
    scope = "roles" if name == setup.RESET else "kc-admin-api"
    path = "/client-scopes/" + scope
    mappers = replies[path + "/protocol-mappers/models"]
    if fault == "grant":
        replies[path + "/scope-mappings"] = {"clientMappings": {"realm-management": {}}}
    elif fault == "extra-mapper":
        mappers.append({"name": "grant", "protocolMapper": "oidc-hardcoded-role-mapper"})
    else:
        mappers[0]["config"]["access.token.claim"] = "false"
    with pytest.raises(setup.ClosureSetupError, match="shared scope"):
        setup.ensure_credential(ReadOnlyAdmin(replies), name, "x" * 64, "manager")


@pytest.mark.parametrize("existing", list(setup.PURPOSES))
def test_independent_provisioning_rejects_stored_secret_reuse(existing):
    replies = {"/clients?clientId=" + name: [] for name in setup.PURPOSES}
    replies["/clients?clientId=" + existing] = [{"clientId": existing, "id": "existing"}]
    replies["/clients/existing/client-secret"] = {"value": "x" * 64}
    admin = ReadOnlyAdmin(replies)
    with pytest.raises(setup.ClosureSetupError, match="stored"):
        if existing == setup.RESET:
            setup.configure(admin, "r" * 64, "x" * 64)
        else:
            setup.configure_reset(admin, "x" * 64)
