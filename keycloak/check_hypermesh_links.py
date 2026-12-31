"""Compare an owner's prior Portal links with the current Keycloak account."""
import json
import sys
from uuid import UUID

from account_closure import NativeAdmin
from admin_endpoint import admin_endpoint
from stage_hypermesh_broker import ALIAS, REALM, ConfigureError, setting


def unique_fields(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate input field")
    return result


def read_comparison(stream):
    raw = stream.read(16385)
    if len(raw) > 16384:
        raise ValueError("Oversized comparison")
    data = json.loads(raw, object_pairs_hook=unique_fields)
    if not isinstance(data, dict) or set(data) != {"previous_sub", "current_sub", "links"}:
        raise ValueError("Expected one account comparison")
    subject = data["previous_sub"]
    if not isinstance(subject, str) or str(UUID(subject)) != subject or subject != data["current_sub"]:
        raise ValueError("Portal subject changed or invalid")
    links = data["links"]
    if not isinstance(links, dict) or not links or not links.keys() <= {"microsoft", ALIAS, "github", "google"}:
        raise ValueError("Expected prior Hypermesh links")
    if any(not isinstance(value, str) or not value.strip() for value in links.values()):
        raise ValueError("Missing upstream identifier")
    return subject, links


def check_links(admin, subject, expected):
    path = f"/users/{subject}"
    user = admin.get(path)
    if not isinstance(user, dict) or user.get("id") != subject or user.get("enabled") is not True:
        raise ValueError("Original account unavailable")
    rows = admin.get(path + "/federated-identity")
    if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
        raise ValueError("Invalid provider response")
    for alias, upstream in expected.items():
        found = [row.get("userId") for row in rows if row.get("identityProvider") == alias]
        if found != [upstream]:
            raise ValueError("Provider link changed")


def main():
    try:
        subject, links = read_comparison(sys.stdin)
        admin = NativeAdmin.login(admin_endpoint(), REALM, setting("KC_BOOTSTRAP_ADMIN_USERNAME"),
                                  setting("KC_BOOTSTRAP_ADMIN_PASSWORD"))
        check_links(admin, subject, links)
    except (ValueError, ConfigureError, RecursionError):
        print("Could not confirm Hypermesh account continuity", file=sys.stderr)
        return 1
    print("Hypermesh account and supplied links preserved")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
