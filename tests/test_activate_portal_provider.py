from pathlib import Path
from unittest.mock import Mock

import pytest


@pytest.fixture
def activation(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "keycloak"))
    import activate_portal_provider as module
    monkeypatch.setattr(module, "prepare_claims", Mock())
    return module


@pytest.mark.parametrize("alias", ["microsoft-hyperme", "google", "github"])
def test_only_selected_registration_changes(activation, monkeypatch, alias):
    prefix = "KC_IDP_" + alias.upper().replace("-", "_")
    monkeypatch.setenv(prefix + "_CLIENT_ID", "registration")
    monkeypatch.setenv(prefix + "_CLIENT_SECRET", "fixture")
    admin = Mock()
    path = "/identity-provider/instances/" + alias
    provider = dict(alias=alias, enabled=False, hideOnLogin=True, trustEmail=False,
                    config=dict(clientId="registration", clientSecret="********", syncMode="IMPORT"))
    admin.get.return_value = provider
    admin.put.side_effect = lambda target, payload: provider.update(payload)
    activation.activate(admin, alias)
    activation.prepare_claims.assert_called_once_with(admin, alias)
    assert provider["enabled"] and provider["hideOnLogin"] and not provider["trustEmail"]
    assert provider["config"] == dict(clientId="registration", clientSecret="fixture", syncMode="IMPORT")
    activation.activate(admin, alias)
    admin.put.assert_called_once_with(path, provider)
    activation.activate(admin, alias, show_on_login=True)
    assert not provider["hideOnLogin"]


def test_wrong_registration_or_mapper_conflict_never_enables(activation, monkeypatch):
    admin = Mock()
    admin.get.return_value = dict(alias="google", config=dict(clientId="id"))
    monkeypatch.setenv("KC_IDP_GOOGLE_CLIENT_ID", "other")
    with pytest.raises(activation.ConfigureError):
        activation.activate(admin, "google")
    activation.prepare_claims.assert_not_called()
    monkeypatch.setenv("KC_IDP_GOOGLE_CLIENT_ID", "id")
    activation.prepare_claims.side_effect = activation.ConfigureError("conflict")
    with pytest.raises(activation.ConfigureError):
        activation.activate(admin, "google")
    admin.put.assert_not_called()
