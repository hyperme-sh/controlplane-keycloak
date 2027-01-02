# controlplane-keycloak

Keycloak realm configuration and reconciliation helpers for Hypermesh
control-plane clients and identity brokers. The declaration is
[`keycloak/import/controlplane-realm.json`](keycloak/import/controlplane-realm.json)
(realm `controlplane`). The Python helpers beside it use the standard library,
talk to the Keycloak Admin API, and bring a live realm in line with that
declaration: public clients, Microsoft / GitHub / Google brokers, account
classification, and the 18+ confirmation gate.

## Why

Renters and hosts sign in to Hypermesh through one control-plane realm. The
portal, the visor and CLI, and host setup each need a stable client, redirect,
scope, and token claim. Keycloak startup import (`--import-realm`) creates a
realm that is not already there and leaves an existing realm unchanged, so
editing the JSON later does not update a running realm. These helpers are that
update path. Broker client secrets stay in the operator's environment and are
never written back into the repository.

Passkeys in the controlplane realm require ES384 with a P-384 key for
registration and sign-in. Existing credentials using another algorithm need
replacement. Microsoft and Google sign-in continue to use their configured
upstream token verification.

## How it works

The realm file is the source of truth for clients, scopes, protocol mappers,
realm roles, and groups. `configure_idp_brokers.py` is the reconcile entry
point. It updates three public clients, then broker credentials and claim
mappers, the portal logout allowlist, and the age-confirmation gate. Each
client step reports its own error and the later steps still run. A second run
updates the same Keycloak client id in place.

| Client | Role |
| --- | --- |
| `controlplane-frontend` | Public authorization-code + PKCE client for the control-plane portal. |
| `hypermesh-native` | Public PKCE and device-code client for the Hypermesh visor and CLI. Redirect is `http://127.0.0.1/callback`. |
| `hypermesh-host-setup` | Device-code client used to sign in while connecting a host. Consent required. Default scopes are `basic` and `email`. Token audience is this client. |
| `s3rch-web` | Public authorization-code + PKCE client for [s3r.ch](https://s3r.ch). Consumers leave it outside the control-plane API client allowlist. |
| `controlplane-mobile` | Public PKCE client for the Expo app. |
| `controlplane-device` | Device-code client for a CLI or embedded sign-in. |
| `controlplane-m2m` | Confidential client-credentials client. The checked-in secret is a development placeholder. |
| `controlplane-api-key` | Public client id used as `azp` when the gateway exchanges an API key for a JWT. |
| `auth-connect-introspection` | Confidential client for payout-session introspection. Applied only by the explicit test issuer step below. |

Realm roles `renter`, `host`, and `admin` are portal grants. Groups `/renter`
and `/host` carry the matching realm roles. The portal and the visor client
both map group membership to a `groups` claim with the full path (`/renter`,
`/host`). Access tokens in the declaration live 300 seconds. The visor client
keeps its own session caps (30 minutes idle, 10 hours max, device code 600
seconds) and uses the realm access-token lifespan.

Identity providers `microsoft`, `github`, and `google` are the login buttons.
Microsoft is the generic OIDC broker with signature validation against
Microsoft's JWKS. Mappers copy broker facts onto the user (`idp_provider`,
`idp_org`, `idp_login`, `idp_account`, `idp_wids`) and session notes onto the
access token (`login_provider`, `entra_tenant_id`, `entra_object_id`).
[Spanopticon](https://github.com/hyperme-sh/spanopticon) stores which enterprise
an organization belongs to. This repository copies the broker claim onto the
user and leaves that binding alone.

`account_types.py` keeps the user-profile attribute `account_type` (`human` or
`service`) editable by an administrator only, and writes it onto tokens.
Browser authenticators it knows (password, OTP, WebAuthn) get an
authentication-method reference with a 300-second lifetime, on create and on
update. Other authenticator settings are left as they are.

`age_confirmation.py` enables Keycloak's terms required action as the 18+
gate, with copy that states the age rule. Accepting stores
`terms_and_conditions` as Unix seconds. The portal treats a missing timestamp
as an unfinished sign-in. Accounts an administrator has classified as
`service`, and Keycloak client service accounts, skip the page.

`account_closure.py` plans, and with `--apply` provisions, two **disabled**
confidential clients (`account-closure-reader`, `account-closure-worker`) for
Spanopticon account closure. They use distinct secrets and narrow
`realm-management` roles. The operator audience is
`spanopticon-account-closure`. The realm role `account:close` is not granted
by default.

The reader and worker use only `basic` and `kc-admin-api`. For User Service,
run `python3 keycloak/account_closure.py --password-reset-only` to preview
and add `--apply` to provision the disabled `operator-password-reset` client.
Use the same administrator settings with a distinct
`PASSWORD_RESET_KEYCLOAK_CLIENT_SECRET` and `PASSWORD_RESET_KEYCLOAK_REALM`
(default `controlplane`). Its default scopes are `basic`, `roles` and
`kc-admin-api`. Both role mappings are limited to `manage-users` and
`view-users` (including its query children). Existing clients with different
shared scopes require separate reconciliation while disabled.

**Treat the reset secret as a realm-wide user administrator credential.**
Keycloak's `manage-users` also permits disabling and deleting users. The
client name describes its consumer, not a restriction to password changes.
Keep the secret in the privileged provisioning context and supply it at
runtime only to User Service's separate private password-reset authority.
Never inject it into the public API, a support console or a closure worker.
The public API calls that authority with `PASSWORD_RESET_AUTHORITY_URL` and
a distinct `PASSWORD_RESET_OPERATIONS_TOKEN`. It must never receive the
Keycloak token. The provisioning command rejects the public caller's URL
setting and leaves the client disabled. Rotate the secret and investigate
realm-wide user changes if it is exposed.

Administrative helpers prefer `KEYCLOAK_INTERNAL_URL`, then `KEYCLOAK_URL`,
then `http://127.0.0.1:8081`. Whitespace and a trailing slash are stripped.
`account_closure.py` is the exception: it requires `KEYCLOAK_INTERNAL_URL`
and accepts only HTTPS or HTTP on localhost.

## Practical use

The helpers are not an installable library (`package = false` in
`pyproject.toml`). Run them from a checkout with Python 3.13. They need a
Keycloak you administer. Point them at a realm you mean to change.

The declaration is a lab default: `sslRequired` is `none`, self-registration
is off, `controlplane-m2m` ships with the placeholder secret
`dev-m2m-client-secret-change-me`, and broker client ids fall back to
`unset-*-client-id` until real values are supplied. Put TLS in front of any
Keycloak that is not on your machine, and replace the placeholder secret
before anything uses `controlplane-m2m`.

### First import

Startup import creates `controlplane` when that realm is absent. Copy the
declaration into Keycloak's import directory and start Keycloak with
`--import-realm`. On the usual distribution image that directory is
`/opt/keycloak/data/import`.

```sh
mkdir -p /opt/keycloak/data/import
cp keycloak/import/controlplane-realm.json /opt/keycloak/data/import/
```

Keycloak substitutes `${VAR:default}` in the imported file. For a Microsoft
directory other than personal accounts, set `KC_IDP_MICROSOFT_ISSUERS` to the
comma-separated exact issuer URLs
(`https://login.microsoftonline.com/<directory-uuid>/v2.0`) before that first
start, and set the matching `KC_IDP_MICROSOFT_*` client id, secret, and tenant.
The file's default issuer is the personal-account issuer
`https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/v2.0`.
Use a directory UUID, not a domain name. Leave `/common/v2.0`, a wildcard, and
an empty issuer unset: signature checks need an exact issuer list.

After the realm exists, further changes go through the reconcile script.

### Reconcile clients and brokers

From the repository root:

```sh
export KEYCLOAK_INTERNAL_URL=http://127.0.0.1:8081
export KC_BOOTSTRAP_ADMIN_USERNAME=admin
export KC_BOOTSTRAP_ADMIN_PASSWORD='replace-me'

# Leave a provider's pair empty to skip it.
export KC_IDP_MICROSOFT_CLIENT_ID='replace-me'
export KC_IDP_MICROSOFT_CLIENT_SECRET='replace-me'
export KC_IDP_MICROSOFT_TENANT_ID=common
export KC_IDP_MICROSOFT_ALLOWED_TENANT_IDS=''

export KC_IDP_GITHUB_CLIENT_ID='replace-me'
export KC_IDP_GITHUB_CLIENT_SECRET='replace-me'
export KC_IDP_GOOGLE_CLIENT_ID='replace-me'
export KC_IDP_GOOGLE_CLIENT_SECRET='replace-me'

python3 keycloak/configure_idp_brokers.py
```

`KC_IDP_MICROSOFT_TENANT_ID` selects the Microsoft endpoint: `common`,
`organizations`, `consumers`, or one directory UUID.
`KC_IDP_MICROSOFT_ALLOWED_TENANT_IDS` is a comma-separated list of work
directory UUIDs. With `common`, an empty list allows only Microsoft's
personal-account tenant. `organizations` requires a non-empty work list.
`consumers` allows only the personal-account tenant. Reconciliation replaces
the issuer list from that policy.

Exit 0 means the client steps and the age gate both applied. Exit 1 means a
client or broker step failed and the age gate applied; the other client steps
still ran. Missing administrator credentials, or a failure to obtain an admin
token, also exit 1 and write nothing. Exit 2 means the age gate did not apply;
treat that as a failed rollout even when clients were updated. Run the script
again after fixing the cause. A rerun updates the existing client. Secrets stay
out of the log.

`KC_TEST_REGISTRATION=1` on that same command opens self-registration on the
realm it is pointed at (email as username, email verification left off). Use
that only on a disposable test realm. The declaration itself keeps
registration closed, and the password grant on `controlplane-frontend` stays
off.

`PAYMENT_CONNECT_NATIVE_ISSUER_ENABLED=true`, together with
`KC_TEST_REGISTRATION=1` and `AUTH_CONNECT_INTROSPECTION_CLIENT_SECRET`, runs
the test-only payout issuer setup in `connect_issuer.py`. Empty and `false`
skip that step. Any other value is an error. Leave the flag unset when you
are only reconciling the portal and the brokers.

### Account classification

Classification is an administrator binding. It is not inferred from the email
address, from realm roles, or from which broker was used.

```sh
export KEYCLOAK_INTERNAL_URL=http://127.0.0.1:8081
export KC_BOOTSTRAP_ADMIN_USERNAME=admin
export KC_BOOTSTRAP_ADMIN_PASSWORD='replace-me'

python3 keycloak/account_types.py \
  --human-user-id 00000000-0000-0000-0000-000000000000 \
  --service-user-id 00000000-0000-0000-0000-000000000001
```

Arguments are Keycloak user UUIDs. Omit either flag to skip that kind. The
same user cannot be passed as both.

### Bootstrap a new realm for Hypermesh alone

Run `python3 keycloak/production_realm.py --portal-only` to print a clean
realm with only the disabled `controlplane-frontend` client, its production
Portal callback and the terms mapper. Both production render modes set
the Portal post-logout redirect to `https://portal.hyperme.sh/signed-out`.
This offline command creates no users or brokers. Use it for a new realm only.
The existing four-site command
still takes a callbacks JSON file. After importing the new realm, the
private issuer owner can prepare one missing provider at a time with
`python3 keycloak/bootstrap_portal_provider.py microsoft` (or `github` or
`google`). Use the configured admin environment and the corresponding
`KC_IDP_<PROVIDER>_CLIENT_ID` and `KC_IDP_<PROVIDER>_CLIENT_SECRET` from
the existing registration. Microsoft uses the same tenant settings as
the broker refresh. Each new provider stays hidden and disabled.
Existing aliases are left alone. This does not install claim mappers
or enable sign-in. Keep these credentials separate from the dedicated
Microsoft registration below.

### Prepare the production Portal Microsoft registration

The private issuer owner runs `python3 keycloak/stage_hypermesh_broker.py`
against the existing controlplane realm with its configured administrator
environment. Resolve the two [Infra references](https://github.com/FyberLabs/infra/blob/main/docs/operations/plane-auth-production.md#prepare-hypermesh-portal-sign-in)
inside the owner runtime as `KC_IDP_MICROSOFT_HYPERME_CLIENT_ID` and
`KC_IDP_MICROSOFT_HYPERME_CLIENT_SECRET`. Keep the shared registrations.

The command checks the production Portal callback and stages a hidden,
disabled `microsoft-hyperme` alias using the existing Microsoft OIDC
template. It leaves an existing matching registration unchanged, including
after activation. It does not modify Google, GitHub, user links, client
mappers or realm defaults. Keep this step separate from the lab broker
refresh, which also reconciles age confirmation across clients.

### Prepare Portal claim mappings

After staging the providers and before activation, run
`python3 keycloak/bootstrap_portal_provider.py --claims-only microsoft-hyperme`
in the private owner environment. Repeat for each other Portal registration
in use (`google`, `github` or `microsoft`). This mode uses admin access only.
It adds missing broker mappers for the selected alias and token mappers
for the Portal client. Both sets are checked for conflicts before the first
write. If a request fails during creation, rerun to add the remaining
mappers. The dedicated Microsoft alias keeps the canonical `microsoft`
provider value. This does not edit terms, logout settings, users, provider
credentials or activation. Organization binding remains with the application.

### Hypermesh Portal terms on a shared production issuer

The production realm renderer maps the issuer timestamp only on
`controlplane-frontend`. With the packaged provider installed, reconcile
the existing realm using `python3 keycloak/age_confirmation.py --portal-only`
with the configured administrator environment. This registers
`hypermesh-portal-terms-v1` without making it a realm default. Only the
protected `hypermesh_portal_terms_v1` timestamp supplies the Portal token
claim `terms_and_conditions`. An older age check or another site's terms
cannot supply that timestamp. Keep the lab broker setup below separate from production.

After authentication, including first and returning broker logins, the
provider asks people without a positive timestamp to accept the
[Hypermesh Terms of Service](https://hyperme.sh/terms) and confirm they
are at least 18. Declining ends that login. The next Portal login asks
again. Other sites keep their own flows because the prompt belongs to
the Portal authentication session. The action leaves Auth policy versions
unchanged.

### Lab age confirmation on its own

`configure_idp_brokers.py` already runs this step. To apply only the gate:

```sh
export KEYCLOAK_INTERNAL_URL=http://127.0.0.1:8081
export KC_BOOTSTRAP_ADMIN_USERNAME=admin
export KC_BOOTSTRAP_ADMIN_PASSWORD='replace-me'
bash scripts/require-age-confirmation.sh
```

A non-zero status means the gate was not applied. People who already have no
`terms_and_conditions` timestamp are asked on their next sign-in.

### Disposable test users

`seed_pan_test_identities.py` creates three accounts in `controlplane` for a
lab realm: `renter` (group and role `renter`), `leaser` (group and role
`host`), and `admin` (realm role `admin`, the portal support role). Passwords
come from `SPANOPTICON_TEST_RENTER_PASSWORD`,
`SPANOPTICON_TEST_LEASER_PASSWORD`, and
`SPANOPTICON_TEST_PORTAL_ADMIN_PASSWORD`. Existing passwords are kept unless
you pass `--rotate-passwords`. A failed or malformed credential read stops the
seed. `--wait-seconds N` waits for Keycloak before seeding.

```sh
export KEYCLOAK_INTERNAL_URL=http://127.0.0.1:8081
export KC_BOOTSTRAP_ADMIN_USERNAME=admin
export KC_BOOTSTRAP_ADMIN_PASSWORD='replace-me'
export SPANOPTICON_TEST_RENTER_PASSWORD='replace-me'
export SPANOPTICON_TEST_LEASER_PASSWORD='replace-me'
export SPANOPTICON_TEST_PORTAL_ADMIN_PASSWORD='replace-me'
python3 keycloak/seed_pan_test_identities.py --wait-seconds 60
```

### Account-closure clients

Without `--apply` the script prints a plan and does not log in:

```sh
python3 keycloak/account_closure.py
```

`--apply` creates the reader and worker clients disabled. They stay disabled,
existing secrets stay in place, and the only operators are the user UUIDs you
pass. Secrets are environment variables:

```sh
export KEYCLOAK_INTERNAL_URL=https://keycloak.example.com
export KC_BOOTSTRAP_ADMIN_USERNAME=admin
export KC_BOOTSTRAP_ADMIN_PASSWORD='replace-me'
export ACCOUNT_CLOSURE_KEYCLOAK_REALM=controlplane
export ACCOUNT_CLOSURE_KEYCLOAK_READER_SECRET='replace-me'
export ACCOUNT_CLOSURE_KEYCLOAK_CLIENT_SECRET='replace-me'
python3 keycloak/account_closure.py --apply \
  --human-user-id 00000000-0000-0000-0000-000000000000
```

`--human-user-id` and `--service-user-id` are optional, repeatable, and must
be exact user UUIDs that already carry the administrator-owned `account_type`.
Drift on an existing closure client, mapper, scope, or secret fails the run.

## How Hypermesh uses it

Hypermesh renters lease capacity and hosts provide it. Both sign in to the
control-plane portal, which is the public client `controlplane-frontend`
(authorization code and PKCE, S256). In this declaration the login redirects
and web origins are the test portal and local development:

- `https://portal.test.hyperme.sh`, including
  `https://portal.test.hyperme.sh/api/auth/callback` and
  `https://portal.test.hyperme.sh/api/auth/callback/keycloak`
- Next.js on `localhost:3000` and `127.0.0.1:3000`
- Vite on `localhost:5173` and `127.0.0.1:5173`

Post-logout redirects, reconciled on every broker run, are
`https://portal.hyperme.sh/signed-out`,
`https://portal.test.hyperme.sh/signed-out`, and the same path on local port
3000.

A person opens the portal, picks Microsoft, GitHub, or Google, and returns to
Keycloak. The 18+ terms page runs before Keycloak issues the authorization
code, so a declined or skipped confirmation never becomes a portal session.
The portal then calls the control plane with that access token. The `groups`
claim tells the portal which surface to open: `/renter` for checkout and
leases (realm role `renter`), `/host` for host status and sell state (realm
role `host`). An administrator assigns those groups. Realm role `admin` is
portal support and is separate from the Keycloak bootstrap administrator
(`KC_BOOTSTRAP_ADMIN_*`). The same `groups` claim is on `hypermesh-native`, so
the visor and CLI can switch tenant with the same membership.

Connecting a machine is a second client. Host setup uses the device
authorization grant on `hypermesh-host-setup` ("Sign in to connect a host").
The access token's audience is that client, and the scopes are `basic` and
`email`. Approval of the host still happens in the dashboard. Callers that
accept the token continue to check tenant membership and host authority.

The visor and CLI use `hypermesh-native`: loopback redirect
`http://127.0.0.1/callback`, PKCE, and the device-code grant. That client is
how an operator on the machine authenticates to the control plane without a
browser session at the portal origin.

Broker claim mappers are what the control plane reads to tell a personal
login from an organization directory (Microsoft tenant id, Google hosted
domain, GitHub login and org). Spanopticon keeps the enterprise binding.
`account_type=service` is how automation passes the age check; a person
cannot get that value by choosing a username.

`s3rch-web` uses browser S256 PKCE. Its [static sign-in contract](docs/features/s3rch-web.md)
lists the exact origins and pages. The renter and host portal uses `controlplane-frontend`.

## Develop and test

Install [uv](https://docs.astral.sh/uv/) 0.11.26 and Python 3.13, then from
the repository root:

```sh
bash scripts/check-tooling.sh
```

That script checks `uv.lock`, compiles `keycloak/`, runs pytest (locked at
9.2.0; the dev dependency is `pytest>=8.4.0`) over `tests/` and
`tests_tools/`, builds `controlplane-keycloak.tar.gz`, checks every archive
member against the checkout, and runs the same tests from the extracted
archive. Both runs must execute the same non-empty test set with no skips.

The tests use fake Admin APIs. A green run checks the declaration, the
helpers, and the archive. Live broker login and the identity seed need a
disposable Keycloak and the environment variables above.

`bash scripts/check-native.sh` separately runs the transferred closure regression
against a digest-pinned Keycloak container from the [canonical pin](docs/releasing.md). Docker is required; missing Docker
fails this lane rather than skipping it. Each source/archive run creates its own
realm with random credentials, binds HTTP only to an ephemeral loopback port and
removes its container and anonymous volumes on exit. No configured realm or
administrator credential is used. Signed tokens prove selected human/AI grants,
disabled-by-default clients, protected internal subjects and actual reader/worker
permissions. The native lane also pins `controlplane-identity` at release tag `v0.15.0` to accept the selected human/AI
tokens and reject the unselected human through the actual consumer validator.

Pull requests and pushes to `main` run
[`.github/workflows/tooling.yml`](.github/workflows/tooling.yml), preserving
the existing offline checks and disposable-realm validation. Matching test
inventories are checked by the scripts and summarized in the job log. Successful pushes to `main` upload the exact validated
tooling archive as `keycloak-test-closure-tooling` with its source revision and SHA256
checksums. Test reports remain temporary. Public jobs use hosted runners; private jobs use
debrunners.
[`.github/workflows/version-policy.yml`](.github/workflows/version-policy.yml)
checks the version recorded for `pyproject.toml`.

## Release and versioning

This checkout's project is `controlplane-keycloak-checks` **0.1.2**
(`pyproject.toml`), on release line `0.1`. The package
publisher is retired. The historical
[v0.24.1 release](https://github.com/hyperme-sh/controlplane-keycloak/releases/tag/v0.24.1)
and existing tags remain unchanged.

The image publisher distributes Keycloak to ACR and GHCR on main pushes.
TEST follows the published channel. See [docs/releasing.md](docs/releasing.md)
for version selection and first publication.

## License

First-party tooling is [Apache-2.0](LICENSE). The source archive includes
that license text. The development dependency (pytest) keeps its own license.

## Configured startup identity

`keycloak/startup_identity.py` runs only after User/Auth binding and ACL
reconciliation of the same private mapping. It creates no password or external
Entra account. It preserves the chosen opaque application subject, adds one
Microsoft federated link, and assigns `realm-management/realm-admin` separately
from application permissions. Conflicting email labels, profile attributes,
broker configuration or prior mappings fail closed. Profile mapping attributes
are administrator-only; retries reuse the same user and link.

The production hyperme.sh site uses the ordinary `microsoft-hyperme` OIDC
provider. The `hyperme-owner-proof` mapper selects the declared owner's
verified Entra claims during Portal login. Its realm resource checks the
active owner's cookie, current declaration, short expiry and exact federated
link before exporting the owner fields. The startup reconciler observes that
existing site link and checks realm-admin policy without changing the site
provider or the linked user.

The `startup-entra` provider extends Keycloak 26.5 OIDC validation. After
signature, issuer, audience and nonce validation, it accepts only the configured
Entra v2 `iss`/`tid`/`oid`/`sub` tuple and supplies verified tenant/account session
notes to the existing application token mappers. Other accounts are refused by
this dedicated alias. The canonical binding selects its alias explicitly; an
existing alias with another provider type is refused before any user writes.
No provider is deleted, no email-linking flow is added, and the ordinary
Microsoft login alias remains available independently.

If the configured alias does not exist, the command creates it from the exact
Entra tenant and audience plus `STARTUP_ENTRA_CLIENT_SECRET_FILE`, a private
owner-supplied application secret. It creates no Entra application or credential.
The provider JAR must already be installed. `binding.keycloak_admin.enabled`
controls the separate realm-admin grant; false never creates that grant.

Build with `bash scripts/build-startup-provider.sh` and install the resulting
JAR in Keycloak's providers directory before configuring `startup-entra`.
The standalone tooling archive includes the tested JAR and its source. Java
unit tests and Python command contracts run in CI; native owner checks also
verify the provider, user, federated link and separate realm grant. Agents do
not run the native suite. Combined scheduled registration is Infra #923.

The command requires `STARTUP_IDENTITY_ENABLED=1`, `KEYCLOAK_INTERNAL_URL`,
`KEYCLOAK_REALM` and `STARTUP_KEYCLOAK_ADMIN_TOKEN_FILE`; its arguments are private
configuration and preceding owner-result files. Credentials are never returned.
No package version or release authorization changes are implied.


## Authenticator enrollment labels

The startup provider JAR includes the optional `tenant-otp-freemarker` login
forms provider. When enabled with `KEYCLOAK_OTP_LABELS_ENABLED=true`, it reads the
administrator-managed client attribute `startup.otp.label.<callback-host>`.
The callback must be an exact HTTPS redirect registered on the current OIDC
client. Infra owns the product and environment values. A missing mapping
uses the realm's configured label. This setting applies when Keycloak issues
new authenticator setup details for the current sign-in.

The successful default-branch tooling workflow uploads the tested JAR in
the `keycloak-test-provider` artifact, with its source revision and checksums.
After installing the JAR in Keycloak's provider directory, set
`KEYCLOAK_OTP_LABELS_ENABLED=true` in the build and server environment.
Select the provider with `spi-login--provider-default=tenant-otp-freemarker`.
An existing TEST container can instead use the regular file
`/opt/keycloak/conf/startup-otp-labels.enabled` as its opt-in. This
allows the TEST controller to keep the original container configuration.

## Optional Hypermesh login theme

`keycloak/themes/hypermesh` extends Keycloak's `keycloak.v2` login theme and
replaces only its shared `footer.ftl` macro. Login, provider selection and
registration retain the upstream forms, with canonical Privacy/Terms links and
the existing 18+ eligibility notice. Links suppress the authentication-page
referrer. No policy acceptance, cookies or authentication behavior is added.
The existing age confirmation and Auth service policy-version ownership remain
unchanged. See Portal #122 and Keycloak #34.

The theme is included in the tooling archive. It is **not installed or selected**
by the realm import or reconciliation helpers. Future authorized deployment
must deliver the theme directory and select `hypermesh` only for the Hypermesh
Portal client's `login_theme` attribute; do not change the shared realm's theme
or apply Hypermesh policy copy to other products. No shared installation or
activation is part of this change.

Offline tests check the static theme boundary. The existing native CI lane
renders login/provider selection and registration with this theme in a new,
disposable realm, without contacting an identity provider or creating a user.
The native fixture mounts the packaged theme read-only and removes the realm
and container independently. Shared TEST readiness remains separately owned.

### Shared TEST disposable renter eligibility

User Service accepts the administrator-managed
`account_closure_disposable_test_renter: ["true"]` attribute for disposable
self-service closure in shared TEST. The existing protection attribute takes
precedence.

The identity owner runs `python3 keycloak/disposable_renter.py --prepare` with
its existing serialized private administration lane. This declares administrator-only
view and edit permissions and enables native registration events if needed.
Use `KEYCLOAK_INTERNAL_URL` and an owner-private token file referenced by
`KEYCLOAK_DISPOSABLE_ADMIN_TOKEN_FILE`. The tool verifies the shared TEST issuer
before sending the token to the realm admin API.

After ordinary Portal signup in the natural Infra batch, pass the trusted
signup record to the identity owner in a private file. Use
`python3 keycloak/disposable_renter.py --signup-binding FILE` in that owner
context. The record contains only the following fields.

| Field | Trusted source |
| --- | --- |
| `schema_version` | Integer 1 |
| `run_id` | Original scheduled GitHub run ID as a string |
| `started_at_ms` | UTC Unix milliseconds recorded before signup began |
| `subject` | Native subject from the verified Portal OIDC signup session |
| `session` | Opaque native session ID (`sid`) from that same verified OIDC session |

Serialize the marker update with other identity-owner profile writes. The
scheduled caller must authenticate the owner handoff and take the subject
and session from its own verified browser session. Keep the binding and
identity-owner token separate and out of logs, artifacts, and browser input.
The binding expires after five minutes. Keycloak matches the new account,
native registration event, and active client session to that binding. A valid
retry verifies the existing marker. The output reports only whether preparation
or marking succeeded. Ordinary signup and profile edits carry no authority to
set the marker.

For continuous TEST execution, the private identity owner provisions
`account-disposable-renter-marker` as a confidential service-account client. Disable browser flows,
password grants, token exchange, full scope and refresh tokens. Scope its
realm-management grants to `view-realm`, `view-events` and `manage-users` and set the
access-token lifespan to at most five minutes. These grants cover the realm and
profile policy reads, registration event reads, and the exact user and session
lookup and marker update. Keycloak's manage-users permission can modify other
user state, so keep this credential behind the private owner process. Portal
has only the checkpoint socket.

Provide the existing private TEST HTTPS admin URL in `KEYCLOAK_INTERNAL_URL` and the
client secret through `KEYCLOAK_DISPOSABLE_CLIENT_SECRET_FILE`, which must be readable only by the identity
owner. `--check-ready` verifies realm discovery, the administrator-only profile
attribute and registration event configuration without changing them. Use the
same secret file for `--signup-binding`. The owner obtains a new client-credentials bearer
for each invocation and refuses refresh tokens, overlong bearer lifetimes and
an unexpected issuer. The separate `--prepare` invocation uses the existing owner
administrator token file.

Use the Keycloak 26.8.4 OCI index for the matching startup provider.

### Check existing Hypermesh account links

The private issuer owner can run `python3 keycloak/check_hypermesh_links.py`
with the same administrator environment as broker staging. Supply one JSON
object on private standard input. Use `previous_sub` and `current_sub` from
the owner's verified Portal sign-ins for the same realm and client. Set
`links` to the prior mapping of provider aliases to exact federated `userId`
strings for that account. Keep these inputs inside the owner runtime.

The check reads the original account and its federated identities. It
requires the same enabled account and each supplied link, even when a
new alias was added. A matching email or display name cannot replace a
link. It never repairs accounts. Failures name the missing administrator
setting or report a fixed reason such as `Provider link changed`. Unexpected
parser errors stay generic. No identifiers or private values are printed.
It checks only the supplied links and does not authenticate a browser or
establish ownership of a newly added identity.

### Reconciler admin and service `private_key_jwt`

See [docs/features/service-client-credentials.md](docs/features/service-client-credentials.md)
for the master-realm reconciler bootstrap client, required environment settings, and
the ES384 inline-JWKS shape the reconciler applies to service clients.

### Automatic production Portal setup

The production ACA tag rollout sets `HYPERMESH_PORTAL_RECONCILE=true`.
The image build packages the public Portal client, terms profile, provider
templates and claim mappers from the Python tooling. After native migration
the Keycloak startup provider applies these in one transaction. It creates a
missing realm or updates the Portal part of an existing one. It enables the
client and shows Google, GitHub and Microsoft (Hypermesh) on the realm login
page. The shared Microsoft registration and user links remain unchanged.
Provider credentials come from the runtime environment. No bootstrap admin
or separate CLI invocation is needed. An image rollback does not undo realm
changes. Without the production setting the provider skips reconciliation.

For the static client, set `HYPERMESH_S3RCH_RECONCILE=true` alongside the
Portal setting. In the same transaction Keycloak creates or updates the
public `s3rch-web` client with the exact production sign-in URLs, both
production origins, S256 and the SEA mappers. It retains the client ID and
realm authentication flows, including MFA. No users or wallet links change.
