# Release compatibility

CI checks the version declared in `pyproject.toml` for MAJOR.MINOR.PATCH syntax on pull requests, main updates and tag pushes.
Patch versions advance independently and preserve the accepted package contract.

Use the immutable version tag to identify a release and the whole-artifact digest
to verify the published bytes. See [Releasing](releasing.md) for this repository's
publication channels.

Spanopticon consumes published component artifacts in its own [release and
qualification flow](https://github.com/hyperme-sh/spanopticon/blob/main/docs/releases.md).

The archived release record preserves the original source revision and published asset digests. [Historical provenance](https://github.com/hyperme-sh/controlplane-keycloak/blob/5ef102e7950c3762663a30e96d671b14adf73760/releases/accepted/provenance.json)
