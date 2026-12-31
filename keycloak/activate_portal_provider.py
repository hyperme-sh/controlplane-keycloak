"""Enable one staged Portal registration in the private production issuer."""
import argparse
import sys

from account_closure import NativeAdmin
from admin_endpoint import admin_endpoint
from bootstrap_portal_provider import prepare_claims
from configure_idp_brokers import ConfigureError, REALM
from stage_hypermesh_broker import ALIAS, PROVIDERS, setting


def activate(admin, alias, show_on_login=False):
    path = f"{PROVIDERS}/{alias}"
    provider = admin.get(path)
    prefix = "KC_IDP_" + alias.upper().replace("-", "_")
    client_id = setting(prefix + "_CLIENT_ID").strip()
    if provider["alias"] != alias or provider["config"]["clientId"] != client_id:
        raise ConfigureError("Portal registration differs")
    prepare_claims(admin, alias)
    hidden = False if show_on_login else provider.get("hideOnLogin", False)
    if provider["enabled"] and hidden == provider.get("hideOnLogin", False):
        return
    # The admin representation can contain a masked secret. Use the registration's
    # private runtime value when writing the complete provider representation.
    config = {**provider["config"], "clientSecret": setting(prefix + "_CLIENT_SECRET")}
    admin.put(path, {**provider, "config": config, "enabled": True, "hideOnLogin": hidden})
    saved = admin.get(path)
    if (saved["alias"] != alias or saved["config"]["clientId"] != client_id
            or saved["enabled"] is not True or saved.get("hideOnLogin", False) != hidden):
        raise ConfigureError("Provider activation was not saved")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("alias", choices=(ALIAS, "google", "github"))
    parser.add_argument("--show-on-login", action="store_true",
                        help="Also expose this provider on the realm-wide login page")
    args = parser.parse_args()
    try:
        admin = NativeAdmin.login(admin_endpoint(), REALM, setting("KC_BOOTSTRAP_ADMIN_USERNAME"),
                                  setting("KC_BOOTSTRAP_ADMIN_PASSWORD"))
        activate(admin, args.alias, args.show_on_login)
    except (RuntimeError, ValueError, LookupError, TypeError, AttributeError, OSError):
        print("Portal provider activation failed", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
