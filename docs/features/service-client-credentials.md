# Service client credentials (private_key_jwt)

Design: [FyberLabs/infra#5693](https://github.com/FyberLabs/infra/issues/5693),
[FyberLabs/infra#5692](https://github.com/FyberLabs/infra/issues/5692). Umbrella:
[FyberLabs/infra#5704](https://github.com/FyberLabs/infra/issues/5704). Tracking:
[hyperme-sh/controlplane-keycloak#127](https://github.com/hyperme-sh/controlplane-keycloak/issues/127).

Internal Hypermesh service clients authenticate with OAuth2 `client_credentials`
and signed-JWT client authentication (`private_key_jwt`) using ES384 (P-384) keys.
Keycloak stores only public keys. There are no shared service client secrets.

## Reconciler admin client (bootstrap exception)

The network reconciler registers and rotates service clients through the Admin
API from inside the private network. Keycloak provisions a dedicated master-realm
client (`spanopticon-reconciler` by default) when startup provisioning is enabled.

| Setting | Purpose |
| --- | --- |
| `SPANOPTICON_RECONCILER_ADMIN_PROVISION=true` | Enable idempotent reconciler admin provisioning at Keycloak startup and in TEST helpers. |
| `SPANOPTICON_RECONCILER_PUBLIC_JWKS` | Inline JSON JWKS (one or two ES384 public keys) for `private_key_jwt`. |
| `SPANOPTICON_RECONCILER_PUBLIC_JWKS_FILE` | File alternative when the inline env var is empty. |
| `SPANOPTICON_RECONCILER_CLIENT_ID` | Optional override of the default `spanopticon-reconciler` client id. |

The reconciler authenticates to the **master** realm with `private_key_jwt`. Its
service account holds only the `manage-clients` role from the master
`controlplane-realm` client, which scopes Admin API access to the `controlplane`
realm. Private keys never enter Keycloak; only public JWKs are written to
`jwks.string`.

Production and enterprise Compose and Helm enable the same provisioning through
the startup provider (`ReconcilerAdminStartup`, registered beside `PortalStartup`
when `HYPERMESH_PORTAL_RECONCILE=true` is irrelevant to this gate). TEST
`keycloak-start.sh` can run `python3 keycloak/reconciler_admin.py` with the
bootstrap admin after `controlplane` exists.

## Service client registration shape

When the reconciler writes a controlplane service client, it sets:

- `clientAuthenticatorType: "client-jwt"`
- `use.jwks.url: "false"`
- `use.jwks.string: "true"`
- `token.endpoint.auth.signing.alg: "ES384"`
- `jwks.string` to a JSON JWKS with one or two ES384 public keys during rotation overlap

Each public JWK includes `kty: "EC"`, `crv: "P-384"`, `kid`, `alg: "ES384"`, and
`use: "sig"`. Python helpers in `keycloak/service_client_jwt.py` build these
fields and merge key-related updates without touching unrelated client settings.

Keycloak 26.8.4 (pinned in this repository) reads inline JWKS only when
`use.jwks.string` is `"true"`. No custom SPI is required. `/admin` stays blocked on
the public production issuer; only the private reconciler uses this credential.
## TEST review clients (HM-044)

For [Infra #5697](https://github.com/FyberLabs/infra/issues/5697), pass one
rendered review service row and its registered public keys to
`service_client_jwt.review_registration`. The reconciler must create or
update the returned client scope before the client, reconcile scope links
by ID and verify the resulting assignments. Keep the scope off realm defaults.
The helper returns representations only and makes no Admin API requests.

The basic scope provides the subject. Each client gets one optional scope
with a single access token audience. The service account classification
belongs on the client. Only `svc-ai-service` requests `plane.ai` for Plane.
Only `svc-aiuditor` requests `verification.status` for Verification.
Neither client administers grants, issues tasks or makes purchases.
