"""Disposable Keycloak check for reconciler private_key_jwt admin and service JWT settings."""

import importlib.util
import json
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("reconciler_admin", ROOT / "keycloak/reconciler_admin.py")
reconciler_admin = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(reconciler_admin)
service_client_jwt = importlib.util.spec_from_file_location(
    "service_client_jwt", ROOT / "keycloak/service_client_jwt.py"
).loader.load_module()

from test_account_closure_setup_native import disposable_issuer


def _es384_pair(kid: str):
    private = ec.generate_private_key(ec.SECP384R1())
    numbers = private.public_key().public_numbers()
    public = {
        "kty": "EC",
        "crv": "P-384",
        "kid": kid,
        "alg": "ES384",
        "use": "sig",
        "x": jwt.utils.base64url_encode(numbers.x.to_bytes(48, "big")).decode(),
        "y": jwt.utils.base64url_encode(numbers.y.to_bytes(48, "big")).decode(),
    }
    return private, public


def _client_assertion(private, client_id: str, token_url: str, kid: str) -> str:
    now = datetime.now(timezone.utc)
    return jwt.encode(
        {
            "iss": client_id,
            "sub": client_id,
            "aud": token_url,
            "jti": uuid.uuid4().hex,
            "exp": int((now + timedelta(minutes=5)).timestamp()),
        },
        private,
        algorithm="ES384",
        headers={"kid": kid, "alg": "ES384", "typ": "JWT"},
    )


@pytest.fixture(scope="module")
def reconciler_fixture(tmp_path_factory):
    reconciler_private, public = _es384_pair("primary")
    settings = {
        "SPANOPTICON_RECONCILER_ADMIN_PROVISION": "true",
        "SPANOPTICON_RECONCILER_PUBLIC_JWKS": json.dumps({"keys": [public]}),
    }
    with disposable_issuer(tmp_path_factory, settings) as (admin, transport, base, _):
        transport.post(
            "/admin/realms",
            headers={"Authorization": "Bearer " + admin.token},
            json={"realm": "controlplane", "enabled": True, "clients": []},
        ).raise_for_status()
        master = admin.__class__(base, "master", admin.canary_reauthenticate())
        reconciler_admin.apply(master, [public])
        yield base, transport, reconciler_private, public


def test_reconciler_admin_private_key_jwt_and_service_client_overlap(reconciler_fixture):
    base, transport, reconciler_private, public = reconciler_fixture
    secondary_private, second_public = _es384_pair("secondary")
    token_url = base + "/realms/master/protocol/openid-connect/token"
    assertion = _client_assertion(reconciler_private, reconciler_admin.CLIENT_ID, token_url, "primary")
    token = transport.post(
        token_url,
        data={
            "grant_type": "client_credentials",
            "client_id": reconciler_admin.CLIENT_ID,
            "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            "client_assertion": assertion,
        },
    )
    token.raise_for_status()
    access = token.json()["access_token"]
    spec = service_client_jwt.merge_client_auth(
        {
            "clientId": "svc-fixture-native",
            "protocol": "openid-connect",
            "name": "svc-fixture-native",
            "serviceAccountsEnabled": True,
        },
        [public, second_public],
    )
    transport.post(
        base + "/admin/realms/controlplane/clients",
        headers={"Authorization": "Bearer " + access},
        json=spec,
    ).raise_for_status()
    service_url = base + "/realms/controlplane/protocol/openid-connect/token"
    for kid, material in (("primary", reconciler_private), ("secondary", secondary_private)):
        assertion = _client_assertion(material, "svc-fixture-native", service_url, kid)
        response = transport.post(
            service_url,
            data={
                "grant_type": "client_credentials",
                "client_id": "svc-fixture-native",
                "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                "client_assertion": assertion,
            },
        )
        response.raise_for_status()
        assert response.json().get("access_token")