"""Render a clean production issuer bootstrap realm without users or secrets."""
import argparse
import json
import re
import sys
from pathlib import Path
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent))
from age_confirmation import PORTAL_MAPPER
from production_site_extensions import extra_production_sites
from s3rch_web import ENROLLMENT_AUDIENCE, PRODUCTION_ORIGINS, SIGN_IN_PATHS, SEA_CLAIMS_MAPPER

CORE_SITES = {
    "fyberlabs-web": {"fyberlabs.com", "www.fyberlabs.com"},
    "controlplane-frontend": {"hyperme.sh", "portal.hyperme.sh"},
    "s3rch-web": {"s3r.ch", "www.s3r.ch"},
}


def production_sites() -> dict[str, set[str]]:
    merged = {key: set(value) for key, value in CORE_SITES.items()}
    for client_id, hosts in extra_production_sites().items():
        if client_id in merged:
            raise ValueError("duplicate production site client id")
        merged[client_id] = set(hosts)
    return merged


def validate_callback(client_id, value):
    if not isinstance(value, str) or not value.isascii() or any(
        character.isspace() or character in "*\\%?#" for character in value
    ):
        raise ValueError("Exact production callback required")
    if client_id == "s3rch-web":
        if value not in {origin + path for origin in PRODUCTION_ORIGINS for path in SIGN_IN_PATHS}:
            raise ValueError("Exact production callback required")
        return value
    url = urlsplit(value)
    sites = production_sites()
    if (url.scheme != "https" or url.netloc not in sites[client_id]
            or not re.fullmatch(r"/[A-Za-z0-9._~!$&'()+,;=:@/-]+", url.path)
            or any(part in (".", "..") for part in url.path.split("/"))):
        raise ValueError("Exact production callback required")
    return value


def render(callbacks):
    sites = production_sites()
    if not isinstance(callbacks, dict) or set(callbacks) != set(sites):
        raise ValueError("All production site callbacks are required")
    return _render(callbacks)


def _render(callbacks):
    clients = []
    for client_id in sorted(callbacks):
        value = callbacks[client_id]
        if client_id == "s3rch-web" and isinstance(value, list):
            redirects = [validate_callback(client_id, uri) for uri in value]
            if not redirects or len(set(redirects)) != len(redirects):
                raise ValueError("Exact production callbacks required")
        else:
            redirects = [validate_callback(client_id, value)]
        clients.append({
            "clientId": client_id,
            "protocol": "openid-connect",
            "enabled": False,
            "publicClient": True,
            "fullScopeAllowed": False,
            "defaultClientScopes": ["basic", "email", "profile", "acr"],
            "optionalClientScopes": [],
            "standardFlowEnabled": True,
            "implicitFlowEnabled": False,
            "directAccessGrantsEnabled": False,
            "serviceAccountsEnabled": False,
            "redirectUris": redirects,
            "attributes": {"pkce.code.challenge.method": "S256"},
        })
        if client_id == "controlplane-frontend":
            clients[-1]["attributes"]["post.logout.redirect.uris"] = "https://portal.hyperme.sh/signed-out"
            clients[-1]["protocolMappers"] = [PORTAL_MAPPER]
        if client_id == "s3rch-web":
            clients[-1]["protocolMappers"] = [ENROLLMENT_AUDIENCE, SEA_CLAIMS_MAPPER]
            clients[-1]["webOrigins"] = sorted({"https://" + urlsplit(uri).netloc for uri in redirects})
    return {
        "realm": "controlplane",
        "enabled": True,
        "sslRequired": "all",
        "webAuthnPolicySignatureAlgorithms": ["ES384"],
        "webAuthnPolicyPasswordlessSignatureAlgorithms": ["ES384"],
        "registrationAllowed": False,
        "resetPasswordAllowed": False,
        "bruteForceProtected": True,
        "clients": clients,
        "users": [],
        "identityProviders": [],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("callbacks", type=Path, nargs="?")
    source.add_argument("--portal-only", action="store_true",
                        help="Bootstrap only the production Hypermesh Portal client")
    args = parser.parse_args()
    try:
        if args.portal_only:
            realm = _render({"controlplane-frontend": "https://portal.hyperme.sh/api/auth/callback/keycloak"})
        else:
            realm = render(json.loads(args.callbacks.read_text()))
        print(json.dumps(realm, indent=2))
    except (OSError, ValueError):
        parser.exit(2, "Production realm inputs refused\n")


if __name__ == "__main__":
    main()
