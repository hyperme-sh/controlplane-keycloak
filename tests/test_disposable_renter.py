"""Offline contracts for owner-only issuance of the shared TEST marker."""

import copy
import sys
from pathlib import Path
from uuid import uuid4

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "keycloak"))

from account_closure import ClosureSetupError, PROTECTED_ATTRIBUTE
from disposable_renter import ISSUER, MARKER, PORTAL_CLIENT, PROFILE, WINDOW_MS, WORKFLOW, issue_marker, prepare
import disposable_renter as disposable

NOW = 1_798_000_012_000
SCHEDULE = {"GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": "FyberLabs/infra",
            "GITHUB_EVENT_NAME": "schedule", "GITHUB_WORKFLOW_REF": WORKFLOW,
            "GITHUB_RUN_ATTEMPT": "1", "GITHUB_RUN_ID": "127"}


class Admin:
    base = "https://private.example"

    def __init__(self, subject, session):
        self.issuer = ISSUER
        self.profile = {"attributes": [], "unmanagedAttributePolicy": "DISABLED"}
        self.signup = True
        self.events_config = {"eventsEnabled": False, "eventsListeners": ["jboss-logging"]}
        self.record = {"id": subject, "enabled": True, "createdTimestamp": NOW - 6000,
                       "username": "renter@example.invalid", "email": "renter@example.invalid",
                       "firstName": "TEST", "lastName": "Renter",
                       "attributes": {"other_admin_field": ["preserved"]}}
        self.registration = [{"type": "REGISTER", "realmId": "realm-uuid", "clientId": PORTAL_CLIENT,
                              "userId": subject, "time": NOW - 5900}]
        self.sessions = [{"id": session, "userId": subject, "start": NOW - 5000,
                          "clients": {"client-uuid": PORTAL_CLIENT}}]
        self.writes = []

    def _request(self, method, url, *, authenticated):
        assert method == "GET" and url == self.base + "/realms/controlplane/.well-known/openid-configuration"
        assert authenticated is False
        return {"issuer": self.issuer}

    def get(self, path):
        if path.startswith("/events?"):
            assert f"user={self.record['id']}" in path and "max=2" in path
            return copy.deepcopy(self.registration)
        return copy.deepcopy({
            "": {"realm": "controlplane", "id": "realm-uuid", "registrationAllowed": self.signup},
            "/events/config": self.events_config, "/users/profile": self.profile,
            f"/users/{self.record['id']}": self.record,
            f"/users/{self.record['id']}/sessions": self.sessions,
        }[path])

    def put(self, path, value):
        self.writes.append(path)
        if path == "/users/profile":
            self.profile = copy.deepcopy(value)
        elif path == "/events/config":
            self.events_config = copy.deepcopy(value)
        else:
            assert path == f"/users/{self.record['id']}"
            assert set(value) == {"attributes", "username", "email", "firstName", "lastName"}
            assert all(value[field] == self.record[field] for field in value.keys() - {"attributes"})
            self.record.update(copy.deepcopy(value))


@pytest.fixture
def binding():
    subject, session = str(uuid4()), "AbcD_123-efGhI456jKlMN78"
    return Admin(subject, session), {
        "schema_version": 1, "run_id": "127", "started_at_ms": NOW - 10_000,
        "subject": subject, "session": session,
    }


def test_owner_prepare_keeps_existing_profile_and_limits_new_event_collection(binding):
    admin, _ = binding
    prepare(admin)
    assert admin.profile == {"attributes": [PROFILE], "unmanagedAttributePolicy": "DISABLED"}
    assert admin.events_config == {"eventsEnabled": True, "eventsExpiration": 900,
                                  "enabledEventTypes": ["REGISTER"], "eventsListeners": ["jboss-logging"]}
    prepare(admin)
    assert admin.writes == ["/users/profile", "/events/config"]


def test_readiness_checks_signup_and_prepared_policy_without_writes(binding):
    admin, _ = binding
    with pytest.raises(ClosureSetupError, match="disposable attribute"):
        disposable.check_ready(admin)
    assert admin.writes == []
    prepare(admin)
    admin.writes.clear()
    disposable.check_ready(admin)
    admin.signup = False
    with pytest.raises(ClosureSetupError, match="signup unavailable"):
        disposable.check_ready(admin)
    admin.signup = True
    admin.events_config["enabledEventTypes"] = ["LOGIN"]
    with pytest.raises(ClosureSetupError, match="audit unverified"):
        disposable.check_ready(admin)
    assert admin.writes == []


@pytest.mark.parametrize("configured", [{}, {"enabledEventTypes": []}, {"enabledEventTypes": ["LOGIN"]}])
def test_prepare_reconciles_enabled_audit_without_registration(binding, configured):
    admin, _ = binding
    admin.events_config = {"eventsEnabled": True, "eventsExpiration": 1800, "eventsListeners": ["jboss-logging"],
                           **configured}
    prepare(admin)
    assert admin.events_config == {"eventsEnabled": True, "eventsExpiration": 1800,
                                  "eventsListeners": ["jboss-logging"],
                                  "enabledEventTypes": [*configured.get("enabledEventTypes", []), "REGISTER"]}
    disposable.check_ready(admin)


@pytest.mark.parametrize("bad_token", [{"expires_in": 301}, {"expires_in": True}, {"refresh_token": "unexpected"},
                                        {"token_type": 3}, {"access_token": None}, None])
def test_scheduled_owner_mints_a_bounded_token_only_after_test_discovery(monkeypatch, bad_token):
    base = "https://identity.test.hyperme.sh:8443"
    calls = []

    class Transport:
        def __init__(self, url, realm, token):
            assert (url, realm, token) == (base, "controlplane", "")
            self.base = url

        def _request(self, method, url, *, authenticated, form=None):
            assert authenticated is False
            calls.append(method)
            if method == "GET":
                assert url == base + "/realms/controlplane/.well-known/openid-configuration"
                return {"issuer": ISSUER}
            assert url == base + "/realms/controlplane/protocol/openid-connect/token"
            assert form == {"grant_type": "client_credentials", "client_id": disposable.OWNER_CLIENT,
                            "client_secret": "a" * 32}
            return {"expires_in": 120, "token_type": "Bearer", "access_token": "native-bearer", **(bad_token or {})}

    monkeypatch.setattr(disposable, "NativeAdmin", Transport)
    for foreign in ("https://auth.hyperme.sh", "https://identity.test.hyperme.sh.example", base + "/foreign"):
        with pytest.raises(ClosureSetupError, match="transport required"):
            disposable.scheduled_admin(foreign, "a" * 32)
    assert calls == []
    if bad_token:
        with pytest.raises(ClosureSetupError, match="Short-lived"):
            disposable.scheduled_admin(base, "a" * 32)
    else:
        assert disposable.scheduled_admin(base, "a" * 32).token == "native-bearer"
    assert calls == ["GET", "POST"]


def test_fresh_native_portal_registration_marks_exact_account_and_retry_is_idempotent(binding):
    admin, handoff = binding
    prepare(admin)
    issue_marker(admin, handoff, SCHEDULE, NOW)
    issue_marker(admin, handoff, SCHEDULE, NOW)
    assert admin.record["attributes"] == {"other_admin_field": ["preserved"], MARKER: ["true"]}
    assert admin.writes.count(f"/users/{handoff['subject']}") == 1


@pytest.mark.parametrize("override", [
    {"GITHUB_EVENT_NAME": "workflow_dispatch"}, {"GITHUB_EVENT_NAME": "pull_request"},
    {"GITHUB_RUN_ATTEMPT": "2"}, {"GITHUB_RUN_ID": "128"}, {"GITHUB_REPOSITORY": "someone/infra"},
])
def test_rejects_unscheduled_or_mismatched_owner_run_before_provider_access(binding, override):
    _, handoff = binding
    with pytest.raises(ClosureSetupError):
        issue_marker(None, handoff, SCHEDULE | override, NOW)


@pytest.mark.parametrize("session", [None, "", "with spaces", "with/slash", "a" * 129])
def test_rejects_invalid_native_session_before_provider_access(binding, session):
    _, handoff = binding
    with pytest.raises(ClosureSetupError, match="Native Portal session identifier"):
        issue_marker(None, {**handoff, "session": session}, SCHEDULE, NOW)


@pytest.mark.parametrize("case", [
    "old", "protected", "other_subject", "client", "event", "broker", "session", "profile", "production",
    "duplicate", "forged_marker", "ordinary_login",
])
def test_declines_nonqualifying_accounts_without_writes(binding, case):
    admin, handoff = binding
    prepare(admin)
    if case == "old":
        admin.record["createdTimestamp"] = NOW - WINDOW_MS
    elif case == "protected":
        admin.record["attributes"][PROTECTED_ATTRIBUTE] = ["true"]
    elif case == "other_subject":
        admin.registration[0]["userId"] = str(uuid4())
    elif case == "client":
        admin.registration[0]["clientId"] = "other-client"
    elif case == "event":
        admin.registration = []
    elif case == "broker":
        admin.registration[0]["details"] = {"identity_provider": "external"}
    elif case == "session":
        admin.sessions[0]["id"] = str(uuid4())
    elif case == "profile":
        admin.profile["attributes"] = [{**PROFILE, "permissions": {"view": ["admin"], "edit": ["user"]}}]
    elif case == "production":
        admin.issuer = "https://auth.hyperme.sh/realms/controlplane"
    elif case == "duplicate":
        admin.registration *= 2
    elif case == "forged_marker":
        admin.record["attributes"][MARKER] = ["false"]
    elif case == "ordinary_login":
        admin.sessions[0]["start"] = NOW - 9000
    admin.writes.clear()
    with pytest.raises(ClosureSetupError):
        issue_marker(admin, handoff, SCHEDULE, NOW)
    assert admin.writes == []
