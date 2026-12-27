# Releasing controlplane-keycloak

The startup provider [POM](../keycloak/startup-provider/pom.xml) owns the
upstream Keycloak version and OCI index digest. Update both properties together.
Maven compiles against that version. CI verifies the tag against the digest and
builds the [canonical image](../keycloak/runtime/Dockerfile) with the verified
provider JAR, Hypermesh themes and Linux amd64 launcher. The launcher defaults
to ACA managed identity. Explicit CLI arguments go directly to kc.sh.

The Java install step uses the read-only workflow token with the GitHub
release asset API. If that download fails, it tries the public Temurin URL
without credentials. Both paths require the same SHA-256 before extraction.
When updating Java, update the asset ID, URL and digest together in
[`install-java.sh`](../scripts/install-java.sh).

Pull requests build without publishing. After the tooling job succeeds on a
push to main, the serialized publisher loads that build and publishes to
`${ACR_NAME}.azurecr.io/controlplane-keycloak` and
`ghcr.io/hyperme-sh/controlplane-keycloak`. It increments the patch of the
highest existing Git or ACR vX.Y.Z tag, using the upstream version as a floor. Image
patches can advance independently of upstream. If GHCR already has the candidate,
the publisher advances one patch at a time until GHCR confirms the tag is absent.
It stops on ambiguous responses or after 100 occupied candidates. A separate job creates the
matching Git tag after the image pushes. It runs without a checkout or Azure
credentials. Retry a failed Git write by rerunning that job. A full retry
reuses an existing commit tag and fills only missing versions. A partial
registry push before Git tagging can consume a patch. Both registries get the local build.
Only the current main revision advances both `latest` tags.
TEST follows latest. Production promotion is separate.

The main-only publisher uses the `keycloak-azure-release` GitHub environment.
Infra federates its OIDC subject to the Keycloak release identity and syncs
`AZURE_CLIENT_ID`, `AZURE_TENANT_ID` and `ACR_NAME` as environment variables.
Tag inventory and publishing require the same bare registry name in `ACR_NAME`. The identity
needs read and push access on the Keycloak repository.
If ACR reports that this specific repository does not exist, the first push
creates it using the next patch above the upstream floor. Other inventory
errors stop publication.
No required reviewers are needed.

GitHub Packages uses the job token. Before pushing to either registry, the
publisher checks the target GHCR manifest with an authenticated registry GET.
Only a 404 with `NAME_UNKNOWN` (first package) or `MANIFEST_UNKNOWN` (new tag)
permits publication. Existing versions are preserved. Denied access and ambiguous responses stop publication.
No manual image workflow, Git release or package version change is involved.
The tooling archive and provider JAR remain available to existing consumers.
Consumer migration and retirement of the Infra publisher are tracked in
[FyberLabs/infra#5144](https://github.com/FyberLabs/infra/issues/5144).

GHCR patch allocation accepts only stable vX.Y.Z tags without leading zeros.
