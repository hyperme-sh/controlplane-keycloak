"""Prepare a disabled base provider or its claim mappings for a new Portal realm."""
import argparse
import json
import os
import sys
from pathlib import Path

from account_closure import ClosureSetupError, NativeAdmin
from admin_endpoint import admin_endpoint
from configure_idp_brokers import ConfigureError, REALM
from idp_enterprise import IdpMapError, claim_copy_mappers, microsoft_endpoints, token_claim_mappers
from stage_hypermesh_broker import ALIAS, PROVIDERS, check_portal, setting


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


def missing_mappers(admin, path, specs):
    missing = []
    existing = {row["name"]: row for row in admin.get(path)}
    for spec in specs:
        current = existing.get(spec["name"])
        if current is None:
            missing.append((path, spec))
        elif (any(current.get(key) != spec.get(key) for key in ("protocolMapper", "identityProviderMapper"))
              or any(current.get("config", {}).get(k) != v for k, v in spec["config"].items())):
            raise ConfigureError(f"Existing mapper differs: {spec['name']}")
    return missing


def prepare_claims(admin, alias):
    client = check_portal(admin)
    path = f"{PROVIDERS}/{alias}"
    provider = admin.get(path)
    source = "microsoft" if alias == ALIAS else alias
    kind = "oidc" if source == "microsoft" else source
    if provider.get("alias") != alias or provider.get("providerId") != kind:
        raise ConfigureError(f"Unexpected provider for {alias}")
    client_path = f"/clients/{client['id']}/protocol-mappers/models"
    # Keep the canonical provider value even for the dedicated Microsoft alias.
    specs = [dict(spec, identityProviderAlias=alias) for spec in claim_copy_mappers()
             if spec["identityProviderAlias"] == source]
    pending = missing_mappers(admin, path + "/mappers", specs)
    pending.extend(missing_mappers(admin, client_path, token_claim_mappers()))
    for target, spec in pending:
        admin.post(target, spec)
    print(f"Prepared {alias} and Portal claim mappings")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    providers = ("microsoft", "github", "google")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("alias", nargs="?", choices=providers)
    mode.add_argument("--claims-only", choices=(*providers, ALIAS),
                      help="Add missing broker and Portal token mappers without provider credentials")
    args = parser.parse_args()
    alias = args.claims_only or args.alias
    try:
        admin = NativeAdmin.login(admin_endpoint(), REALM, setting("KC_BOOTSTRAP_ADMIN_USERNAME"),
                                  setting("KC_BOOTSTRAP_ADMIN_PASSWORD"))
        if args.claims_only:
            prepare_claims(admin, alias)
        else:
            bootstrap(admin, alias)
    except (ClosureSetupError, ConfigureError, IdpMapError) as exc:
        print(f"Could not prepare {alias}: {exc}", file=sys.stderr)
        return 1
    except (OSError, ValueError, KeyError,
            TypeError, AttributeError, StopIteration):
        print(f"Could not prepare {alias}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
