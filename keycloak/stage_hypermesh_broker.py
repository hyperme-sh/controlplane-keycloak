"""Prepare only the production Portal Microsoft alias in the private issuer."""
import os
import sys

from account_closure import ClosureSetupError, NativeAdmin
from admin_endpoint import admin_endpoint
from configure_idp_brokers import ConfigureError, FRONTEND_CLIENT_ID, REALM, disabled_site_broker

ALIAS = "microsoft-hyperme"
PROVIDERS = "/identity-provider/instances"
CALLBACK = "https://portal.hyperme.sh/api/auth/callback/keycloak"


def setting(name):
    value = os.environ.get(name, "")
    if not value.strip():
        raise ConfigureError(f"Missing {name}")
    return value


def check_portal(admin):
    clients = admin.get(f"/clients?clientId={FRONTEND_CLIENT_ID}")
    if (len(clients) != 1 or clients[0].get("clientId") != FRONTEND_CLIENT_ID
            or CALLBACK not in clients[0].get("redirectUris", [])):
        raise ConfigureError("Production Portal callback missing")
    return clients[0]


def stage(admin):
    client_id = setting("KC_IDP_MICROSOFT_HYPERME_CLIENT_ID").strip()
    secret = setting("KC_IDP_MICROSOFT_HYPERME_CLIENT_SECRET")
    check_portal(admin)

    # Listing distinguishes an absent alias from an unsuccessful admin request.
    existing = any(row.get("alias") == ALIAS for row in admin.get(PROVIDERS))
    if not existing:
        template = admin.get(f"{PROVIDERS}/microsoft")
        if not template.get("firstBrokerLoginFlowAlias"):
            raise ConfigureError("Missing Microsoft broker login flow")
        admin.post(PROVIDERS, disabled_site_broker(template, "microsoft", "hyperme", client_id, secret))

    current = admin.get(f"{PROVIDERS}/{ALIAS}")
    if (current.get("alias") != ALIAS or current.get("providerId") != "oidc"
            or current.get("config", {}).get("clientId") != client_id):
        raise ConfigureError("Unexpected Microsoft Portal broker registration")
    if not existing and (current.get("enabled") is not False or current.get("hideOnLogin") is not True):
        raise ConfigureError("Microsoft Portal broker was not staged disabled and hidden")
    print("Existing microsoft-hyperme registration unchanged" if existing else "Staged disabled microsoft-hyperme")


def main():
    try:
        admin = NativeAdmin.login(admin_endpoint(), REALM, setting("KC_BOOTSTRAP_ADMIN_USERNAME"),
                                  setting("KC_BOOTSTRAP_ADMIN_PASSWORD"))
        stage(admin)
    except (ConfigureError, ClosureSetupError) as exc:
        print(f"Portal broker preparation failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
