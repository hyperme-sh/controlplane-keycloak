from pathlib import Path
from unittest.mock import Mock

import pytest


@pytest.fixture
def portal(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "keycloak"))
    import portal_client
    monkeypatch.setattr(portal_client, "ensure_portal_terms", Mock())
    return portal_client


def test_existing_client_keeps_other_settings_and_repeated_setup_is_idle(portal):
    admin = Mock()
    client = dict(id="p", clientId=portal.FRONTEND_CLIENT_ID, enabled=True,
                  redirectUris=["https://other.example/callback"],
                  attributes={"custom": "yes", portal.LOGOUT: "https://other.example/logout"})
    admin.get.side_effect = lambda path: [client] if "?" in path else client
    admin.put.side_effect = lambda path, patch: client.update(patch)
    portal.reconcile(admin)
    portal.reconcile(admin)
    admin.post.assert_not_called()
    admin.put.assert_called_once_with("/clients/p", {
        "id": "p", "clientId": portal.FRONTEND_CLIENT_ID, "enabled": True,
        "redirectUris": ["https://other.example/callback", portal.CALLBACK],
        "attributes": {"custom": "yes", portal.LOGOUT:
                       "https://other.example/logout##https://portal.hyperme.sh/signed-out"},
    })


def test_missing_client_stays_disabled_until_terms_and_explicit_activation(portal):
    admin = Mock()
    client = {}
    admin.post.side_effect = lambda path, spec: client.update(spec, id="p")
    admin.get.side_effect = lambda path: ([client] if client else []) if "?" in path else client
    admin.put.side_effect = lambda path, patch: client.update(patch)
    portal.reconcile(admin)
    assert client["enabled"] is False and client["publicClient"]
    assert client["attributes"]["pkce.code.challenge.method"] == "S256"
    portal.ensure_portal_terms.side_effect = RuntimeError()
    with pytest.raises(RuntimeError):
        portal.reconcile(admin, activate=True)
    admin.put.assert_not_called()
    portal.ensure_portal_terms.side_effect = None
    portal.reconcile(admin, activate=True)
    admin.put.assert_called_once_with("/clients/p", client)
