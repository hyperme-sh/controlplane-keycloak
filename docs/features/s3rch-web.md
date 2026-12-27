# Static s3r.ch sign-in

The public client `s3rch-web` uses authorization code with S256 PKCE.
The browser returns to its current page on https://s3r.ch, https://www.s3r.ch
or https://test.s3r.ch. The realm imports and reconciles those three exact
web origins and 13 exact redirect paths on each origin.

- `/`
- `/contacts`
- `/feed`
- `/feed/squad`
- `/forum`
- `/identity/devices`
- `/media`

The Workers Assets SPA fallback in [the static build](https://github.com/FyberLabs/s3r.ch/pull/931)
preserves the requested pathname. Each non-root page registers both exact
forms, such as `/feed` and `/feed/`. The root appears once. This gives 26
production URLs and 13 TEST URLs. Double slashes are invalid. Local development
requires a separate local realm. The shared client has no loopback redirects.

The production bootstrap accepts a production page or a list of production
pages from the [operator catalog](https://github.com/FyberLabs/infra/pull/5286).
It derives origins from that selection and leaves login disabled.
See [the delivery order](https://github.com/hyperme-sh/docs/blob/main/architecture/delivery-shapes.md)
and [the API index](https://github.com/hyperme-sh/spanopticon/issues/245).

## SEA identity claims

The `hyperme-s3rch-sea-claims` protocol mapper runs for ID and access tokens
of `s3rch-web` in the `controlplane` realm. It uses the authenticated Keycloak
user ID as the OIDC subject selector. It never derives a SEA key from a
subject, wallet address, profile attribute or browser parameter. Any sign-in
method that authenticates the same issuer account uses this lookup. The wallet flow below has its own issuer subject.

## Sign in with Ethereum

In TEST, set `S3RCH_SIWE_ENABLED=true` and enable Keycloak's experimental
`transient-users` feature. The standard login form for the registered PKCE
client offers **Sign in with Ethereum** to browsers with an injected wallet.
The wallet must use Ethereum mainnet and support personal signing with an
externally owned account. No transaction, RPC or contract wallet is involved.

Keycloak creates the [SIWE message](https://eips.ethereum.org/EIPS/eip-4361)
using its configured HTTPS issuer, the checksummed address, chain 1 and
a random nonce. The 120-second challenge belongs to one authentication tab.
The issuer atomically consumes it and verifies the signature with Web3j.

A transient user has no local profile to populate. The issuer sets the OIDC
subject to `siwe-` plus the lowercase SHA-256 hex of the UTF-8 string
`s3rch-web/siwe/1/<checksummed address>`. The existing SEA enrollment and
ACL lookup use this subject on first login, subsequent logins and refresh.
Wallet sign-in never links an account. Linking requires a separate explicit
user request. No wallet key, recovery material or link table is stored.

The operator supplies `S3RCH_OAUTH_ISSUER`, `S3RCH_SPANOPTICON_TENANT_ID`,
`S3RCH_ACL_SOURCE_ID`, `S3RCH_ACL_ORIGIN` (the HTTPS edge origin) and
`S3RCH_ACL_API_KEY` to Keycloak. Use a dedicated subject bound to the
[ACL issuer projection](https://github.com/hyperme-sh/acl-service/pull/336)
with the credential-source scope. Keep the key out of the realm and client.

ACL checks the complete history and conditional head update through
[Plane](https://github.com/hyperme-sh/plane/pull/60). The mapper requires
the exact tenant, source, credential and evaluation second. It shares one
decision within the token request and reads again on refresh. Missing
configuration, lookup failure or an ineligible mapping leaves both claims
absent. No login or recovery state is stored by the mapper.

The existing interactive age and terms client list stays unchanged. Adding
a product to that policy requires a separate decision by the identity owner.
These claims convey signing identity only and grant no age or terms status.

Each Keycloak process allows two simultaneous ACL lookups. Further requests
skip the lookup and receive neither SEA claim while both slots are busy.

## Browser API access

The issuer operator can enable a space-separated subset of the browser
operations in `S3RCH_BROWSER_SCOPES`. Missing, empty or unknown entries disable
the additional grant. Only the access token of a mapped account gets the
additional `s3rch-web` audience and selected scopes. No browser request chooses
the tenant or expands that selection.

- ACL read and write operations cover contacts, statements, delegations,
  media and signed vault requests.
- Storage read and write operations cover objects, records, media records
  and encrypted payloads. Observation, retirement and allocation issuance
  have separate permissions.
- `turn:allocate` authorizes a short-lived relay allocation.

The issuer does not delegate credential-source access, private vault storage,
replay consumption or administrative access. Each resource owner
checks current authorization. See the [edge contract](https://github.com/hyperme-sh/controlplane-edge/pull/146).

## Enrollment audience

Every s3rch-web access token includes `s3rch-sea-enrollment` so an account
can prove key possession to [Auth](https://github.com/hyperme-sh/auth-service/pull/175)
before it has a SEA mapping. This mapper adds no scopes, roles, ID token
claims or general browser API access. The existing SEA and API scope
decisions remain independent. See [HM-007](https://github.com/hyperme-sh/docs/blob/main/planning/roadmap.md).

The production bootstrap also declares the access-only enrollment audience.
Import still leaves the client disabled. The owner must reconcile the mapper
on an existing realm before enabling production browser verification.

### TEST fixture permissions

The exact TEST realm issuer can opt in to room-webhooks subscribe, list,
remove and inbox, social account, consent, post and revoke, both payments
sandbox operations and [browser attestation](https://github.com/hyperme-sh/oracles/blob/main/docs/features/browser-attestation.md).
The `oracles:attest` scope allows a public observation through Edge, which
binds the tenant. These permissions are available only on the
enrolled browser access token. The signed webhook sender stays private.
Unknown entries invalidate the configured grant. No production scope is added.

The TEST operator can select the exact fixture set as a group with
`S3RCH_BROWSER_SCOPES=s3rch:test-fixtures`. The issuer never emits the group
name as a token permission and rejects the group on other issuers.
