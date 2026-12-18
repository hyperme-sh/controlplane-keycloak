# Releasing controlplane-keycloak

The startup provider [POM](../keycloak/startup-provider/pom.xml) owns the
upstream Keycloak version and OCI index digest. Update both properties together.
Maven compiles against that version. CI verifies the tag against the digest and
builds the [canonical image](../keycloak/runtime/Dockerfile) with the verified
provider JAR, Hypermesh themes and Linux amd64 launcher. The launcher defaults
to ACA managed identity. Explicit CLI arguments go directly to kc.sh.

Pull requests build without publishing. After the tooling job succeeds on a
push to main, the serialized publisher loads that build and publishes to
`acrfybercg47.azurecr.io/controlplane-keycloak` and
`ghcr.io/hyperme-sh/controlplane-keycloak`. It increments the patch of the
highest existing ACR vX.Y.Z tag, using the upstream version as a floor. Image
patches can advance independently of upstream. The publisher locks the ACR
tag, refuses to overwrite GHCR versions and checks manifest digests before
advancing both `latest` tags. A partial publication can consume a patch.
TEST follows latest. Production promotion is separate.

The publisher needs main-branch Azure OIDC federation, AZURE_CLIENT_ID and
AZURE_TENANT_ID repository variables, and access to read, push and protect tags
in the existing ACR repository. GitHub Packages uses the job token.
No manual image workflow, Git release or package version change is involved.
The tooling archive and provider JAR remain available to existing consumers.
Consumer migration and retirement of the Infra publisher are tracked in
[FyberLabs/infra#5144](https://github.com/FyberLabs/infra/issues/5144).
