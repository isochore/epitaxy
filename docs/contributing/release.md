# Releases

Epitaxy has no release yet.

A tag `vMAJOR.MINOR.PATCH`, with an optional `-PRERELEASE` suffix, starts
`.github/workflows/release.yaml`. It runs `make e2e`, then `release-build.yaml`:

- five images for `linux/amd64` and `linux/arm64`, each built on a native runner, pushed to
  `ghcr.io/isochore/epitaxy/<image>` and signed with cosign,
- SLSA provenance for each manifest list, and an SPDX SBOM attestation for each platform image,
- the Helm chart at `ghcr.io/isochore/epitaxy/charts/epitaxy`, with the image digests in its values,
  signed and attested,
- a draft GitHub release with the CRDs, the chart, the SBOMs, the CBOM of Epitaxy and `checksums.txt`.

## Make a release

1. Make sure that the `CI` workflow and the nightly `e2e` workflow are green on the commit.
2. Tag the commit on `main` and push the tag: `git tag -s v1.2.3 && git push origin v1.2.3`.
3. Read the draft release and its files, then publish it: `gh release edit v1.2.3 --draft=false`.

The repository must be public before you push the first tag. GitHub makes attestations for a private
repository only on the Enterprise Cloud plan, so the image jobs fail after they push the images.
Before the first release is published, make the six packages public in the package settings of the
repository owner. GHCR creates them as private.

If a job fails, run the failed jobs again. Do not move a tag that pushed images: make a new version.

## The CBOM of Epitaxy

The `self-cbom` scenario of `make e2e` reads the LiveCBOM documents that Epitaxy made for its own
workloads in `epitaxy-system`. The sensor skips its own connections, so `epitaxy-probe` has no document. The release attaches one CycloneDX 1.7 file for each. The
documents come from a build of the tagged commit in the test cluster, not from the pushed images.
They hold what the probe and the engine observed during the tests.

## Verify a release

You need `cosign` 3, `gh`, `helm`, `jq` and `docker` with buildx.

```sh
VERSION=1.2.3
REPO=isochore/epitaxy
IMAGE=ghcr.io/$REPO/epitaxy-operator
ID=https://github.com/$REPO/.github/workflows/release-build.yaml@refs/tags/v$VERSION
ISSUER=https://token.actions.githubusercontent.com
SIGNER=$REPO/.github/workflows/release-build.yaml
DIGEST=$(docker buildx imagetools inspect $IMAGE:$VERSION --format '{{json .Manifest}}' | jq -r .digest)
```

Image signature and provenance:

```sh
cosign verify $IMAGE@$DIGEST --certificate-identity $ID --certificate-oidc-issuer $ISSUER
gh attestation verify oci://$IMAGE@$DIGEST --repo $REPO --signer-workflow $SIGNER \
  --source-ref refs/tags/v$VERSION
```

SBOM. Each platform image has its own SBOM, so use the digest of the platform:

```sh
PLATFORM=$(docker buildx imagetools inspect $IMAGE:$VERSION --raw |
  jq -r '.manifests[] | select(.platform.architecture == "amd64") | .digest')
gh attestation verify oci://$IMAGE@$PLATFORM --repo $REPO --signer-workflow $SIGNER \
  --source-ref refs/tags/v$VERSION --predicate-type https://spdx.dev/Document/v2.3 \
  --format json --jq '.[0].verificationResult.statement.predicate' >sbom.spdx.json
```

The SBOM lists the packages of the base image and the Go modules or Rust crates of the binary. It
does not list the C libraries that `epitaxy-probe` links statically (libbpf, libelf, zlib, zstd).

Chart. `helm pull` prints the digest:

```sh
helm pull oci://ghcr.io/$REPO/charts/epitaxy --version $VERSION
CHART=ghcr.io/$REPO/charts/epitaxy@sha256:...
cosign verify $CHART --certificate-identity $ID --certificate-oidc-issuer $ISSUER
gh attestation verify oci://$CHART --repo $REPO --signer-workflow $SIGNER \
  --source-ref refs/tags/v$VERSION
```

The verified chart pins each image by digest.

Release files:

```sh
gh release download v$VERSION --repo $REPO
sha256sum -c checksums.txt
```
