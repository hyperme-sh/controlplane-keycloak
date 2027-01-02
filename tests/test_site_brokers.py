"""Offline contracts for optional, disabled provider staging."""
import importlib
import sys
from pathlib import Path
from unittest.mock import Mock

import pytest


@pytest.fixture
def broker(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "keycloak"))
    module = importlib.import_module("configure_idp_brokers")
    monkeypatch.setattr(module, "_env", lambda name: "")
    return module


def test_no_credentials_means_no_admin_calls(broker):
    admin = Mock()
    broker.prepare_site_brokers(admin)
    assert not admin.mock_calls


def test_partial_credentials_refuse_before_writes(broker, monkeypatch):
    admin = Mock()
    monkeypatch.setattr(broker, "_env", {"KC_IDP_GITHUB_S3RCH_CLIENT_ID": "new-client"}.get)
    with pytest.raises(broker.ConfigureError, match="Incomplete site broker credentials"):
        broker.prepare_site_brokers(admin)
    assert not admin.mock_calls


def test_staging_copies_only_safe_template_fields(broker, monkeypatch):
    values = {"KC_IDP_GITHUB_S3RCH_CLIENT_ID": "new-client",
              "KC_IDP_GITHUB_S3RCH_CLIENT_SECRET": "new-secret"}
    monkeypatch.setattr(broker, "_env", values.get)
    admin = Mock()
    template = {"providerId": "github", "firstBrokerLoginFlowAlias": "approved-flow",
                "storeToken": True, "mappers": [{"name": "operator"}],
                "config": {"clientId": "old", "clientSecret": "old", "defaultScope": "read:user"}}
    monkeypatch.setattr(broker, "_provider", lambda admin, alias: template if alias == "github" else None)
    broker.prepare_site_brokers(admin)
    path, staged = admin.post.call_args.args
    assert path == "/identity-provider/instances"
    assert staged["alias"] == "github-s3rch"
    assert staged["firstBrokerLoginFlowAlias"] == "approved-flow"
    assert not staged["enabled"] and staged["hideOnLogin"]
    assert not staged["storeToken"] and not staged["addReadTokenRoleOnCreate"]
    assert "mappers" not in staged
    assert staged["config"] == {"clientId": "new-client", "clientSecret": "new-secret",
                                "defaultScope": "read:user"}
    assert template["config"]["clientSecret"] == "old"


def test_existing_matching_alias_is_left_alone(broker, monkeypatch):
    values = {"KC_IDP_GITHUB_S3RCH_CLIENT_ID": "new-client",
              "KC_IDP_GITHUB_S3RCH_CLIENT_SECRET": "new-secret"}
    monkeypatch.setattr(broker, "_env", values.get)
    admin = Mock()
    monkeypatch.setattr(broker, "_provider", lambda admin, alias: {
        "config": {"clientId": "new-client"}, "enabled": True,
    })
    broker.prepare_site_brokers(admin)
    assert not admin.mock_calls


@pytest.fixture
def portal(monkeypatch, broker):
    module = importlib.import_module("stage_hypermesh_broker")
    monkeypatch.setenv("KC_IDP_MICROSOFT_HYPERME_CLIENT_ID", "portal-client")
    monkeypatch.setenv("KC_IDP_MICROSOFT_HYPERME_CLIENT_SECRET", "fixture-private")
    monkeypatch.setenv("KC_IDP_GOOGLE_S3RCH_CLIENT_ID", "other-site")
    return module


def portal_client():
    return [{"clientId": "controlplane-frontend",
             "redirectUris": ["https://portal.hyperme.sh/api/auth/callback/keycloak"]}]


def test_private_owner_stages_only_portal_and_checks_result(portal, capsys):
    admin = Mock()
    template = {"providerId": "oidc", "firstBrokerLoginFlowAlias": "first broker login",
                "config": {"clientSecret": "existing-private", "issuer": "https://issuer.invalid"}}
    admin.get.side_effect = [portal_client(), [{"alias": "microsoft"}], template,
                             {"alias": "microsoft-hyperme", "providerId": "oidc", "enabled": False,
                              "hideOnLogin": True, "config": {"clientId": "portal-client"}}]
    portal.stage(admin)
    admin.post.assert_called_once()
    path, staged = admin.post.call_args.args
    assert path == "/identity-provider/instances"
    assert staged["alias"] == "microsoft-hyperme"
    assert staged["enabled"] is False and staged["hideOnLogin"] is True
    assert staged["config"] == {"clientId": "portal-client", "clientSecret": "fixture-private",
                                "issuer": "https://issuer.invalid"}
    assert admin.get.call_args.args == ("/identity-provider/instances/microsoft-hyperme",)
    admin.put.assert_not_called()
    assert "private" not in capsys.readouterr().out


def test_private_owner_preserves_enabled_alias_and_links(portal):
    admin = Mock()
    alias = {"alias": portal.ALIAS, "providerId": "oidc", "enabled": True,
             "config": {"clientId": "portal-client"}}
    admin.get.side_effect = [portal_client(), [alias], alias]
    portal.stage(admin)
    admin.post.assert_not_called()
    admin.put.assert_not_called()
    admin.delete.assert_not_called()


def test_private_owner_never_falls_back_to_shared_secret(portal, monkeypatch):
    monkeypatch.delenv("KC_IDP_MICROSOFT_HYPERME_CLIENT_SECRET")
    monkeypatch.setenv("KC_IDP_MICROSOFT_CLIENT_SECRET", "shared-private")
    admin = Mock()
    with pytest.raises(portal.ConfigureError, match="KC_IDP_MICROSOFT_HYPERME_CLIENT_SECRET"):
        portal.stage(admin)
    assert not admin.mock_calls


def test_private_owner_leaves_other_realms_untouched(portal):
    admin = Mock()
    admin.get.return_value = [{"clientId": "controlplane-frontend",
                               "redirectUris": ["https://portal.test.hyperme.sh/api/auth/callback/keycloak"]}]
    with pytest.raises(portal.ConfigureError, match="callback"):
        portal.stage(admin)
    admin.post.assert_not_called()


def test_private_owner_does_not_replace_conflicting_registration(portal):
    admin = Mock()
    alias = {"alias": portal.ALIAS, "providerId": "oidc", "config": {"clientId": "other"}}
    admin.get.side_effect = [portal_client(), [alias], alias]
    with pytest.raises(portal.ConfigureError, match="registration"):
        portal.stage(admin)
    admin.post.assert_not_called()
    admin.put.assert_not_called()


@pytest.mark.parametrize("alias,kind", [("microsoft", "oidc"), ("github", "github"), ("google", "google")])
def test_bootstrap_one_base_provider(portal, monkeypatch, capsys, alias, kind):
    module = importlib.import_module("bootstrap_portal_provider")
    monkeypatch.setenv(f"KC_IDP_{alias.upper()}_CLIENT_ID", "base-client")
    monkeypatch.setenv(f"KC_IDP_{alias.upper()}_CLIENT_SECRET", "base-private")
    monkeypatch.setenv("KC_IDP_MICROSOFT_TENANT_ID", "consumers")
    admin = Mock()
    saved = {"alias": alias, "providerId": kind, "enabled": False, "hideOnLogin": True,
             "config": {"clientId": "base-client"}}
    admin.get.side_effect = [portal_client(), [], saved]
    module.bootstrap(admin, alias)
    admin.post.assert_called_once()
    path, row = admin.post.call_args.args
    assert path == portal.PROVIDERS
    assert row["alias"] == alias and row["providerId"] == kind
    assert row["enabled"] is False and row["hideOnLogin"] is True
    assert row["trustEmail"] is False
    assert row["config"]["clientId"] == "base-client"
    assert row["config"]["clientSecret"] == "base-private"
    assert "${" not in str(row)
    if alias == "microsoft":
        assert "/consumers/" in row["config"]["authorizationUrl"]
        assert row["config"]["validateSignature"] == "true"
    assert "private" not in capsys.readouterr().out


def test_bootstrap_preserves_existing_provider(portal):
    module = importlib.import_module("bootstrap_portal_provider")
    admin = Mock()
    admin.get.side_effect = [portal_client(), [{"alias": "google", "enabled": True}]]
    module.bootstrap(admin, "google")
    admin.post.assert_not_called()
    admin.put.assert_not_called()


def test_bootstrap_does_not_use_dedicated_credentials(portal, monkeypatch):
    module = importlib.import_module("bootstrap_portal_provider")
    monkeypatch.delenv("KC_IDP_MICROSOFT_CLIENT_ID", raising=False)
    admin = Mock()
    admin.get.side_effect = [portal_client(), []]
    with pytest.raises(portal.ConfigureError, match="KC_IDP_MICROSOFT_CLIENT_ID"):
        module.bootstrap(admin, "microsoft")
    admin.post.assert_not_called()


@pytest.mark.parametrize("alias,kind,count", [
    ("microsoft-hyperme", "oidc", 5), ("microsoft", "oidc", 5),
    ("google", "google", 2), ("github", "github", 2),
])
def test_claims_only_targets_one_provider_and_portal(portal, monkeypatch, alias, kind, count):
    module = importlib.import_module("bootstrap_portal_provider")
    admin = Mock()
    client = [{**portal_client()[0], "id": "portal-id"}]
    provider = {"alias": alias, "providerId": kind}
    terms = {"name": "terms_and_conditions"}
    admin.get.side_effect = [client, provider, [], [terms]]
    monkeypatch.setattr(module.NativeAdmin, "login", Mock(return_value=admin))
    monkeypatch.setenv("KC_BOOTSTRAP_ADMIN_USERNAME", "fixture")
    monkeypatch.setenv("KC_BOOTSTRAP_ADMIN_PASSWORD", "fixture")
    monkeypatch.setattr(sys, "argv", ["bootstrap_portal_provider.py", "--claims-only", alias])
    assert module.main() == 0
    broker_path = f"{portal.PROVIDERS}/{alias}/mappers"
    client_path = "/clients/portal-id/protocol-mappers/models"
    writes = [call.args for call in admin.post.call_args_list]
    brokers = [row for path, row in writes if path == broker_path]
    tokens = [row for path, row in writes if path == client_path]
    assert len(brokers) == count
    assert all(row["identityProviderAlias"] == alias for row in brokers)
    assert tokens == module.token_claim_mappers()
    assert len(writes) == count + len(tokens)
    if kind == "oidc":
        assert next(row for row in brokers if row["name"] == "microsoft-provider")[
            "config"]["attribute.value"] == "microsoft"

    admin.post.reset_mock()
    admin.get.side_effect = [client, provider, brokers, [terms, *tokens]]
    module.prepare_claims(admin, alias)
    admin.post.assert_not_called()
    admin.put.assert_not_called()
    admin.delete.assert_not_called()


def test_claims_preserve_conflicting_mapper(portal):
    module = importlib.import_module("bootstrap_portal_provider")
    admin = Mock()
    spec = module.token_claim_mappers()[-1]
    admin.get.side_effect = [
        [{**portal_client()[0], "id": "portal-id"}],
        {"alias": "github", "providerId": "github"},
        [],
        [{**spec, "config": {"claim.name": "different"}}],
    ]
    with pytest.raises(portal.ConfigureError, match="Existing mapper differs"):
        module.prepare_claims(admin, "github")
    admin.post.assert_not_called()
    admin.put.assert_not_called()


def test_provider_reports_native_failure(portal, monkeypatch, capsys):
    module = importlib.import_module("bootstrap_portal_provider")
    monkeypatch.setattr(sys, "argv", ["bootstrap_portal_provider.py", "google"])
    monkeypatch.setenv("KC_BOOTSTRAP_ADMIN_USERNAME", "fixture")
    monkeypatch.setenv("KC_BOOTSTRAP_ADMIN_PASSWORD", "fixture-private")
    failure = module.ClosureSetupError("Native provisioning request unavailable")
    monkeypatch.setattr(module.NativeAdmin, "login", Mock(side_effect=failure))
    assert module.main() == 1
    error = capsys.readouterr().err
    assert str(failure) in error and "fixture-private" not in error


def test_invalid_tenant_names_settings_without_values(portal):
    module = importlib.import_module("bootstrap_portal_provider")
    with pytest.raises(module.IdpMapError) as error:
        module.microsoft_endpoints("invalid-private")
    assert "KC_IDP_MICROSOFT_TENANT_ID" in str(error.value)
    assert "KC_IDP_MICROSOFT_ALLOWED_TENANT_IDS" in str(error.value)
    assert "invalid-private" not in str(error.value)


def test_extra_site_brokers_seam_loads_configured_slug_and_validates_env(broker, monkeypatch):
    admin = Mock()
    monkeypatch.setattr(
        broker,
        "_env",
        {
            "CONTROLPLANE_KEYCLOAK_EXTRA_SITE_BROKERS": '["tenant-a"]',
            "KC_IDP_GITHUB_TENANT-A_CLIENT_ID": "cid",
        }.get,
    )
    with pytest.raises(broker.ConfigureError, match="github-tenant-a"):
        broker.prepare_site_brokers(admin)

    monkeypatch.setattr(
        broker,
        "_env",
        {"CONTROLPLANE_KEYCLOAK_EXTRA_SITE_BROKERS": "[bad-json"}.get,
    )
    with pytest.raises(broker.ConfigureError, match="CONTROLPLANE_KEYCLOAK_EXTRA_SITE_BROKERS"):
        broker.prepare_site_brokers(admin)


def test_production_site_extensions_supports_multiple_packs_and_names_env(monkeypatch, tmp_path):
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "keycloak"))
    import production_site_extensions as ext

    a = tmp_path / "a.json"
    b = tmp_path / "b.json"
    a.write_text('{"site-a": ["a.example"]}', encoding="utf-8")
    b.write_text('{"site-b": ["b.example"]}', encoding="utf-8")
    monkeypatch.setenv("CONTROLPLANE_KEYCLOAK_PRODUCTION_SITE_CLIENTS_PATH", f'["{a}", "{b}"]')
    assert ext.extra_production_sites() == {"site-a": {"a.example"}, "site-b": {"b.example"}}

    monkeypatch.setenv("CONTROLPLANE_KEYCLOAK_PRODUCTION_SITE_CLIENTS_PATH", str(tmp_path / "missing.json"))
    with pytest.raises(FileNotFoundError, match="CONTROLPLANE_KEYCLOAK_PRODUCTION_SITE_CLIENTS_PATH"):
        ext.extra_production_sites()


@pytest.mark.parametrize("extra", ['["hyperme"]', '["hyperme", "s3rch", "hyperme"]'])
def test_extra_site_brokers_deduplicate_builtin_aliases(broker, monkeypatch, extra):
    values = {
        "CONTROLPLANE_KEYCLOAK_EXTRA_SITE_BROKERS": extra,
        "KC_IDP_MICROSOFT_HYPERME_CLIENT_ID": "portal-client",
        "KC_IDP_MICROSOFT_HYPERME_CLIENT_SECRET": "portal-secret",
        "KC_IDP_GITHUB_HYPERME_CLIENT_ID": "github-client",
        "KC_IDP_GITHUB_HYPERME_CLIENT_SECRET": "github-secret",
        "KC_IDP_GOOGLE_S3RCH_CLIENT_ID": "other-client",
        "KC_IDP_GOOGLE_S3RCH_CLIENT_SECRET": "other-secret",
    }
    monkeypatch.setattr(broker, "_env", values.get)
    template = {"firstBrokerLoginFlowAlias": "approved-flow", "config": {}}
    monkeypatch.setattr(broker, "_provider", lambda admin, alias: {
        **template, "providerId": "oidc" if alias == "microsoft" else alias,
    } if alias in ("microsoft", "github", "google") else None)
    admin = Mock()
    broker.prepare_site_brokers(admin)
    aliases = [call.args[1]["alias"] for call in admin.post.call_args_list]
    assert sorted(aliases) == ["github-hyperme", "google-s3rch", "microsoft-hyperme"]
