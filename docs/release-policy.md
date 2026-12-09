# Release compatibility

This component's declared release line is **0.1**. Owner CI checks
the tracked version policy on pull requests, main updates and tag pushes.
Patch versions advance independently and preserve the accepted package contract.

Use the immutable version tag to identify a release and the whole-artifact digest
to verify the published bytes. See [Releasing](releasing.md) for this repository's
publication channels.

Spanopticon consumes published component artifacts in its own [release and
qualification flow](https://github.com/hyperme-sh/spanopticon/blob/main/docs/releases.md).

The archived release record preserves the original source revision and published asset digests. [Historical provenance](https://github.com/hyperme-sh/controlplane-keycloak/blob/5ef102e7950c3762663a30e96d671b14adf73760/releases/accepted/provenance.json)
