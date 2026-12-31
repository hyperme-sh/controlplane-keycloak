"""Account continuity contracts with a fake private issuer."""
import importlib
import io
import json
from pathlib import Path
from unittest.mock import Mock, call

import pytest

SUB = "01133b96-41f1-4939-8389-32883eeef689"
LINKS = {"microsoft": "old-private", "github": "github-private", "google": "google-private"}
INPUT = {"previous_sub": SUB, "current_sub": SUB, "links": LINKS}
USER = {"id": SUB, "enabled": True}
ROWS = [{"identityProvider": alias, "userId": value} for alias, value in LINKS.items()]


@pytest.fixture
def checker(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "keycloak"))
    module = importlib.import_module("check_hypermesh_links")
    monkeypatch.setattr(module.NativeAdmin, "login", Mock())
    monkeypatch.setattr(module, "setting", lambda name: "fixture")
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(INPUT)))
    return module


def test_additive_link_preserves_original_account(checker, capsys):
    admin = checker.NativeAdmin.login.return_value
    extra = {"identityProvider": "microsoft-hyperme", "userId": "new-private"}
    admin.get.side_effect = [USER, [extra, *reversed(ROWS)]]
    assert checker.main() == 0
    assert admin.mock_calls == [call.get(f"/users/{SUB}"), call.get(f"/users/{SUB}/federated-identity")]
    assert capsys.readouterr().out == "Hypermesh account and supplied links preserved\n"


@pytest.mark.parametrize("user,rows", [
    (dict(USER, enabled=False), ROWS), (dict(USER, id="other"), ROWS),
    (USER, ROWS[1:]), (USER, ROWS + ROWS), (USER, None),
    (USER, [dict(ROWS[0], userId="other", userName="old-private"), *ROWS[1:]]),
    (USER, [dict(ROWS[0], identityProvider="microsoft-hyperme"), *ROWS[1:]]),
])
def test_link_loss_never_relinks_or_logs_identifiers(checker, user, rows, capsys):
    admin = checker.NativeAdmin.login.return_value
    admin.get.side_effect = [user, rows]
    assert checker.main() == 1
    assert all(method == "get" for method, _, _ in admin.mock_calls)
    assert capsys.readouterr() == ("", "Could not confirm Hypermesh account continuity\n")


@pytest.mark.parametrize("raw", [
    json.dumps(dict(INPUT, current_sub="d8d0e5b9-9d2a-4243-aa20-55f650aac3c3")),
    json.dumps(dict(INPUT, links={})), json.dumps(dict(INPUT, links={"google": ""})),
    json.dumps(dict(INPUT, links={"other-site": "private"})),
    json.dumps(dict(INPUT, previous_sub="..", current_sub="..")),
    json.dumps(INPUT).replace('"links":', '"links": {}, "links":'),
    "{" * 17000,
])
def test_invalid_input_never_contacts_admin(checker, monkeypatch, raw):
    monkeypatch.setattr("sys.stdin", io.StringIO(raw))
    assert checker.main() == 1
    checker.NativeAdmin.login.assert_not_called()
