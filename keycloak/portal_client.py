"""Prepare or explicitly activate the Portal client on an existing production realm."""
import argparse
import sys

from account_closure import NativeAdmin
from admin_endpoint import admin_endpoint
from age_confirmation import ensure_portal_terms
from configure_idp_brokers import ConfigureError, FRONTEND_CLIENT_ID, REALM
from production_realm import _render
from stage_hypermesh_broker import CALLBACK, check_portal, setting

LOGOUT = "post.logout.redirect.uris"


def reconcile(admin, activate=False):
    desired = _render({FRONTEND_CLIENT_ID: CALLBACK})["clients"][0]
    rows = admin.get(f"/clients?clientId={FRONTEND_CLIENT_ID}")
    if rows == []:
        admin.post("/clients", desired)
        client = check_portal(admin)
    elif len(rows) == 1 and rows[0]["clientId"] == FRONTEND_CLIENT_ID:
        client = rows[0]
    else:
        raise ConfigureError("Ambiguous Portal client")
    path = f"/clients/{client['id']}"
    current = admin.get(path)
    attrs = current.get("attributes") or {}
    redirects = current.get("redirectUris") or []
    logout = desired["attributes"][LOGOUT]
    returns = [uri for uri in attrs.get(LOGOUT, "").split("##") if uri]
    changes = {}
    if CALLBACK not in redirects:
        changes["redirectUris"] = [*redirects, CALLBACK]
    if logout not in returns:
        changes["attributes"] = {**attrs, LOGOUT: "##".join([*returns, logout])}
    if changes:
        admin.put(path, {**current, **changes})
    saved = admin.get(path)
    if (CALLBACK not in saved["redirectUris"]
            or logout not in saved["attributes"][LOGOUT].split("##")):
        raise ConfigureError("Portal redirects were not saved")
    ensure_portal_terms(admin)
    if activate and not saved["enabled"]:
        admin.put(path, {**admin.get(path), "enabled": True})
        if not admin.get(path)["enabled"]:
            raise ConfigureError("Portal client remains disabled")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--activate", action="store_true", help="Enable sign-in after preparing terms")
    args = parser.parse_args()
    try:
        admin = NativeAdmin.login(admin_endpoint(), REALM, setting("KC_BOOTSTRAP_ADMIN_USERNAME"),
                                  setting("KC_BOOTSTRAP_ADMIN_PASSWORD"))
        reconcile(admin, args.activate)
    except (RuntimeError, ValueError, LookupError, TypeError, AttributeError, OSError):
        print("Portal client setup failed", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
