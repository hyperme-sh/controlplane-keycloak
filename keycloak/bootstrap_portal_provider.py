"""Add one missing, disabled base provider to a new Portal realm."""
import argparse
import json
import os
import sys
from pathlib import Path

from account_closure import NativeAdmin
from admin_endpoint import admin_endpoint
from configure_idp_brokers import ConfigureError, REALM
from idp_enterprise import IdpMapError, microsoft_endpoints
from stage_hypermesh_broker import PROVIDERS, check_portal, setting


def bootstrap(admin, alias):
    check_portal(admin)
    if any(row["alias"] == alias for row in admin.get(PROVIDERS)):
        print(f"Existing {alias} unchanged")
        return

    source = Path(__file__).with_name("import") / "controlplane-realm.json"
    templates = json.loads(source.read_text())["identityProviders"]
    provider = next(row for row in templates if row["alias"] == alias)
    provider.update(enabled=False, hideOnLogin=True, trustEmail=False)
    config = provider["config"]
    prefix = f"KC_IDP_{alias.upper()}"
    config.update(clientId=setting(prefix + "_CLIENT_ID").strip(),
                  clientSecret=setting(prefix + "_CLIENT_SECRET"))
    if alias == "microsoft":
        config.update(microsoft_endpoints(os.getenv("KC_IDP_MICROSOFT_TENANT_ID"),
                                          os.getenv("KC_IDP_MICROSOFT_ALLOWED_TENANT_IDS", "")))

    admin.post(PROVIDERS, provider)
    saved = admin.get(f"{PROVIDERS}/{alias}")
    if (saved.get("alias") != alias or saved.get("providerId") != provider["providerId"]
            or saved.get("config", {}).get("clientId") != config["clientId"]
            or saved.get("enabled") is not False or saved.get("hideOnLogin") is not True):
        raise ConfigureError("Provider registration differs")
    print(f"Created disabled {alias}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("alias", choices=("microsoft", "github", "google"))
    args = parser.parse_args()
    try:
        admin = NativeAdmin.login(admin_endpoint(), REALM, setting("KC_BOOTSTRAP_ADMIN_USERNAME"),
                                  setting("KC_BOOTSTRAP_ADMIN_PASSWORD"))
        bootstrap(admin, args.alias)
    except (ConfigureError, IdpMapError) as exc:
        print(f"Could not prepare {args.alias} provider: {exc}", file=sys.stderr)
        return 1
    except (OSError, ValueError, KeyError,
            TypeError, AttributeError, StopIteration):
        print(f"Could not prepare {args.alias} provider", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
