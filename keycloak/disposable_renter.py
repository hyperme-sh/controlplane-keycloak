"""Verify an owner-bound Portal signup before recording TEST closure eligibility."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import sys
import time
from urllib.parse import urlencode, urlsplit

from account_closure import ClosureSetupError, NativeAdmin, PROTECTED_ATTRIBUTE, identifier, rows
from startup_contract import InvalidBinding, read_private

ISSUER = "https://auth.test.hyperme.sh/realms/controlplane"
REALM = "controlplane"
PORTAL_CLIENT = "controlplane-frontend"
MARKER_CLIENT = "account-disposable-renter-marker"
MARKER = "account_closure_disposable_test_renter"
PROFILE = {
    "name": MARKER,
    "displayName": "Disposable TEST renter",
    "multivalued": False,
    "permissions": {"view": ["admin"], "edit": ["admin"]},
    "validations": {"options": {"options": ["true"]}},
}
WORKFLOW = "FyberLabs/infra/.github/workflows/nightly-integration.yml@refs/heads/main"
WINDOW_MS = 300_000


def need(condition, message):
    if not condition:
        raise ClosureSetupError(message)


def require_test_issuer(admin):
    discovery = admin._request("GET", admin.base + "/realms/controlplane/.well-known/openid-configuration",
                               authenticated=False)
    need(isinstance(discovery, dict) and discovery.get("issuer") == ISSUER, "Shared TEST issuer required")


def require_test_realm(admin):
    require_test_issuer(admin)
    realm = admin.get("")
    need(isinstance(realm, dict) and realm.get("realm") == REALM and isinstance(realm.get("id"), str)
         and bool(realm["id"]), "Shared TEST realm required")
    return realm["id"]


def profile_policy(admin, *, prepare=False):
    profile = admin.get("/users/profile")
    need(isinstance(profile, dict), "Native profile policy unavailable")
    attributes = rows(profile.get("attributes"))
    found = [attribute for attribute in attributes if attribute.get("name") == MARKER]
    if not found and prepare:
        admin.put("/users/profile", {**profile, "attributes": [*attributes, PROFILE]})
        return profile_policy(admin)
    need(len(found) == 1 and all(found[0].get(key) == value for key, value in PROFILE.items())
         and not found[0].get("required") and not found[0].get("selector"),
         "Administrator-only disposable attribute requires reconciliation")


def marker_admin(base, secret, *, factory=NativeAdmin):
    need(urlsplit(base).scheme == urlsplit(ISSUER).scheme, "Trusted TEST issuer transport required")
    need(isinstance(secret, str) and re.fullmatch(r"[!-~]{32,512}", secret),
         "Private disposable marker client secret required")
    admin = factory(base, REALM, "")
    require_test_issuer(admin)
    result = admin._request("POST", admin.base + "/realms/controlplane/protocol/openid-connect/token",
                            form={"grant_type": "client_credentials", "client_id": MARKER_CLIENT,
                                  "client_secret": secret}, authenticated=False)
    need(isinstance(result, dict) and result.get("token_type") == "Bearer"
         and type(result.get("expires_in")) is int and 0 < result["expires_in"] <= WINDOW_MS // 1000
         and not result.get("refresh_token") and isinstance(result.get("access_token"), str)
         and re.fullmatch(r"[!-~]{1,16384}", result["access_token"]),
         "Short-lived disposable marker bearer required")
    admin.token = result["access_token"]
    return admin


def check_ready(admin):
    require_test_realm(admin)
    profile_policy(admin)
    events = admin.get("/events/config")
    need(isinstance(events, dict) and events.get("eventsEnabled") is True,
         "Native registration audit unverified")
    enabled_types = events.get("enabledEventTypes")
    need(enabled_types is None or isinstance(enabled_types, list)
         and all(isinstance(name, str) for name in enabled_types)
         and (not enabled_types or "REGISTER" in enabled_types),
         "Native registration audit unverified")


def prepare(admin):
    require_test_realm(admin)
    profile_policy(admin, prepare=True)
    events = admin.get("/events/config")
    need(isinstance(events, dict), "Native registration audit unavailable")
    types = events.get("enabledEventTypes") or []
    need(isinstance(types, list) and all(isinstance(name, str) for name in types),
         "Native registration audit configuration differs")
    if events.get("eventsEnabled") is not True:
        admin.put("/events/config", {**events, "eventsEnabled": True, "eventsExpiration": 900,
                                     "enabledEventTypes": sorted({*types, "REGISTER"})})
    elif types and "REGISTER" not in types:
        admin.put("/events/config", {**events, "enabledEventTypes": [*types, "REGISTER"]})
    verified = admin.get("/events/config")
    need(isinstance(verified, dict) and verified.get("eventsEnabled") is True
         and (not verified.get("enabledEventTypes") or "REGISTER" in verified["enabledEventTypes"]),
         "Native registration audit unverified")


def checked_handoff(value, env, now_ms):
    run = env.get("GITHUB_RUN_ID", "")
    need(env.get("GITHUB_ACTIONS") == "true" and env.get("GITHUB_EVENT_NAME") == "schedule"
         and env.get("GITHUB_REPOSITORY") == "FyberLabs/infra"
         and env.get("GITHUB_WORKFLOW_REF") == WORKFLOW and env.get("GITHUB_RUN_ATTEMPT") == "1"
         and re.fullmatch(r"[1-9][0-9]{0,19}", run), "Natural scheduled Infra context required")
    need(isinstance(value, dict) and set(value) == {"schema_version", "run_id", "started_at_ms", "subject", "session"}
         and type(value["schema_version"]) is int and value["schema_version"] == 1
         and value["run_id"] == run and type(value["started_at_ms"]) is int
         and now_ms - WINDOW_MS <= value["started_at_ms"] <= now_ms, "Fresh owner signup binding required")
    session = value["session"]
    need(isinstance(session, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,128}", session),
         "Native Portal session identifier required")
    return identifier(value["subject"]), session, value["started_at_ms"]


def issue_marker(admin, handoff, env, now_ms):
    subject, session_id, started = checked_handoff(handoff, env, now_ms)
    realm_id = require_test_realm(admin)
    profile_policy(admin)
    path = "/users/" + subject
    user = admin.get(path)
    need(isinstance(user, dict) and user.get("id") == subject and user.get("enabled") is True
         and not user.get("federationLink") and not user.get("serviceAccountClientId")
         and type(user.get("createdTimestamp")) is int and started <= user["createdTimestamp"] <= now_ms,
         "Fresh native renter account required")
    attributes = user.get("attributes", {})
    need(isinstance(attributes, dict) and PROTECTED_ATTRIBUTE not in attributes
         and ("account_type" not in attributes or attributes["account_type"] == ["human"])
         and (MARKER not in attributes or attributes[MARKER] == ["true"]),
         "Disposable identity policy refused the account")

    query = urlencode({"type": "REGISTER", "user": subject, "client": PORTAL_CLIENT, "max": 2})
    registrations = rows(admin.get("/events?" + query))
    need(len(registrations) == 1, "Exact native Portal registration required")
    event = registrations[0]
    details = event.get("details") or {}
    need(event.get("type") == "REGISTER" and event.get("realmId") == realm_id
         and event.get("clientId") == PORTAL_CLIENT and event.get("userId") == subject and not event.get("error")
         and type(event.get("time")) is int and user["createdTimestamp"] <= event["time"] <= now_ms
         and isinstance(details, dict) and not details.get("identity_provider")
         and details.get("register_method") in (None, "form"), "Exact native Portal registration required")

    active = [session for session in rows(admin.get(path + "/sessions")) if session.get("id") == session_id]
    need(len(active) == 1 and active[0].get("userId") == subject and type(active[0].get("start")) is int
         and event["time"] // 1000 <= active[0]["start"] // 1000 <= now_ms // 1000
         and isinstance(active[0].get("clients"), dict) and PORTAL_CLIENT in active[0]["clients"].values(),
         "Bound native Portal session required")

    if MARKER not in attributes:
        # Recheck the account immediately before the update to retain its current profile.
        current = admin.get(path)
        need(current == user, "Native renter account changed during verification")
        # Keycloak validates the standard profile fields alongside custom attributes.
        profile = {field: current[field] for field in ("username", "firstName", "lastName", "email")
                   if field in current}
        admin.put(path, {**profile, "attributes": {**attributes, MARKER: ["true"]}})
    updated = admin.get(path)
    need(isinstance(updated, dict) and updated.get("id") == subject and isinstance(updated.get("attributes"), dict)
         and PROTECTED_ATTRIBUTE not in updated["attributes"] and updated["attributes"].get(MARKER) == ["true"],
         "Disposable renter marker unverified")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--prepare", action="store_true")
    mode.add_argument("--check-ready", action="store_true")
    mode.add_argument("--signup-binding", type=Path)
    args = parser.parse_args()
    env = os.environ
    try:
        if args.signup_binding:
            binding = json.loads(read_private(args.signup_binding))
            checked_handoff(binding, env, time.time_ns() // 1_000_000)
        base = env["KEYCLOAK_INTERNAL_URL"]
        secret_file = env.get("KEYCLOAK_DISPOSABLE_CLIENT_SECRET_FILE")
        if secret_file:
            need(not args.prepare and not env.get("KEYCLOAK_DISPOSABLE_ADMIN_TOKEN_FILE"),
                 "Choose one private marker credential source")
            admin = marker_admin(base, read_private(Path(secret_file)).decode("ascii").strip())
        else:
            token = read_private(Path(env["KEYCLOAK_DISPOSABLE_ADMIN_TOKEN_FILE"])).decode("ascii").strip()
            need(re.fullmatch(r"[!-~]{1,16384}", token), "Private identity-owner credential required")
            admin = NativeAdmin(base, REALM, token)
        if args.prepare:
            prepare(admin)
            status = "prepared"
        elif args.check_ready:
            check_ready(admin)
            status = "ready"
        else:
            issue_marker(admin, binding, env, time.time_ns() // 1_000_000)
            status = "marker_verified"
    except (ClosureSetupError, InvalidBinding, ValueError, KeyError, RecursionError):
        print("TEST disposable signup verification refused", file=sys.stderr)
        return 1
    print(json.dumps({"schema_version": 1, "status": status}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
