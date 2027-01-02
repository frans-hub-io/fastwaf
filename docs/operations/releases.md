# Releases and verification

Every FastWAF release is built by a public GitHub Actions workflow from a tag on `main`. Everything it publishes, except the [rule feed](rule-feed.md), is
signed without a long-lived key (keyless signatures from the workflow's GitHub identity, recorded in the Sigstore
transparency log), so you can check where an artifact came from before you run it.

| Artifact | Where | What is signed or attested |
|---|---|---|
| Container image | `docker.io/franshub/fastwaf`, `ghcr.io/frans-hub-io/fastwaf` | cosign signature on the image index; SBOM attestations (SPDX, CycloneDX) on each platform image; build provenance |
| Helm chart | `oci://ghcr.io/frans-hub-io/charts/fastwaf` | cosign signature; build provenance |
| Rule pack | GitHub release asset `fastwaf-rules-<version>.tar.gz` | `.sha256` file, cosign bundle `.sigstore.json`, build provenance |
| Rule pack, own release | GitHub release `rules-v<version>`, `oci://ghcr.io/frans-hub-io/fastwaf-rules` | same files as above; cosign signature and build provenance on the OCI artifact |
| Rule feed | `oci://ghcr.io/frans-hub-io/fastwaf-feed:stable` | Ed25519 signature over `feed.json`, checked with the key that the chart ships |
| Static binaries | GitHub release assets `fastwaf_<version>_linux_<arch>.tar.gz` (the binary and `LICENSE`; `NOTICE` too from 0.1.3) | listed in `SHA256SUMS`, which is signed |
| SBOMs | GitHub release assets `sbom-*.json` | listed in `SHA256SUMS` |

The signing identity of every release artifact is the release workflow at the release tag:

```text
https://github.com/frans-hub-io/fastwaf/.github/workflows/release.yml@refs/tags/v0.6.0
```

with the OIDC issuer `https://token.actions.githubusercontent.com`. Replace `v0.6.0` with the version you verify. To
accept any release of this repository, use `--certificate-identity-regexp` with
`^https://github\.com/frans-hub-io/fastwaf/\.github/workflows/release\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$`.

You need [cosign](https://docs.sigstore.dev/cosign/system_config/installation/) 3.x. The release signs with cosign 3,
which stores image and chart signatures in the newer bundle format; cosign 2.x reports "no signatures found" for them.
The examples use shell variables:

```sh
VERSION=0.6.0
IDENTITY="https://github.com/frans-hub-io/fastwaf/.github/workflows/release.yml@refs/tags/v${VERSION}"
ISSUER=https://token.actions.githubusercontent.com
```

## Container image

```sh
cosign verify \
  --certificate-identity "$IDENTITY" \
  --certificate-oidc-issuer "$ISSUER" \
  ghcr.io/frans-hub-io/fastwaf:${VERSION}
```

The same command works for `docker.io/franshub/fastwaf:${VERSION}`. Both registries hold the same image index,
so the digests are equal. In production pin the digest, not the tag: resolve it once, verify it, and set it as
`image.digest` in the chart values.

```sh
docker buildx imagetools inspect ghcr.io/frans-hub-io/fastwaf:${VERSION} --format '{{json .Manifest.Digest}}'
```

### Provenance

```sh
gh attestation verify oci://ghcr.io/frans-hub-io/fastwaf:${VERSION} --repo frans-hub-io/fastwaf
```

The attestation states the repository, the commit and the workflow run that built the image.

### SBOM

SBOMs are attested to each platform image (the digests under the index). List them, then verify and read one:

```sh
docker buildx imagetools inspect ghcr.io/frans-hub-io/fastwaf:${VERSION} --format '{{json .Manifest.Manifests}}'

cosign verify-attestation \
  --type spdxjson \
  --certificate-identity "$IDENTITY" \
  --certificate-oidc-issuer "$ISSUER" \
  ghcr.io/frans-hub-io/fastwaf@sha256:<platform-digest> \
  | jq -r '.payload | @base64d | fromjson | .predicate' > sbom.spdx.json
```

Use `--type cyclonedx` for the CycloneDX document. The same files are release assets
(`sbom-image-<arch>.spdx.json`, `sbom-image-<arch>.cdx.json`), together with `sbom-source.spdx.json` and
`sbom-source.cdx.json`, which list every crate in `Cargo.lock`. The release binaries are built with
[cargo-auditable](https://github.com/rust-secure-code/cargo-auditable), which embeds the exact list of crates compiled
into the binary, so the image SBOM names those crates and their versions as well as the base image packages.
The release workflow fails before attesting when an image SBOM names no crate at all or names an Enterprise crate
(`scripts/ci/sbom-no-enterprise.py`): the Community image contains only Apache-2.0 FastWAF code and its dependencies.

## Helm chart

```sh
cosign verify \
  --certificate-identity "$IDENTITY" \
  --certificate-oidc-issuer "$ISSUER" \
  ghcr.io/frans-hub-io/charts/fastwaf:${VERSION}

helm install fastwaf oci://ghcr.io/frans-hub-io/charts/fastwaf --version ${VERSION} \
  --namespace fastwaf-system --create-namespace \
  --set-json 'networkPolicy.gatewaySelectors=[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"envoy-gateway-system"}},"podSelector":{"matchLabels":{"app.kubernetes.io/managed-by":"envoy-gateway"}}}]'
```

`networkPolicy.gatewaySelectors` is required; the example is for Envoy Gateway, see [Install](../getting-started/install.md#3-fastwaf)
for the other gateways.

The chart version equals the FastWAF version, and the chart's default image tag is the same version.

## Rule pack

The rule pack holds the CVE rule packs (`cve/*.yaml`), the notices of the CRS rule sets (`crs/NOTICE-*`), the
[rule catalog](../reference/rule-catalog.md) (`catalog.json`) and the Apache-2.0 license text. Download the three files of the release, then:

```sh
sha256sum -c fastwaf-rules-${VERSION}.tar.gz.sha256

cosign verify-blob \
  --bundle fastwaf-rules-${VERSION}.tar.gz.sigstore.json \
  --certificate-identity "$IDENTITY" \
  --certificate-oidc-issuer "$ISSUER" \
  fastwaf-rules-${VERSION}.tar.gz
```

The archive is reproducible: it holds sorted entries with zero timestamps and owners, so the same sources give the
same checksum. The packs inside are the ones the controller installs as `FastWafRuleSet` objects; see
[CVE rule packs](../concepts/cve-packs.md) for how they apply and how to turn them off.

## Rule pack releases

The CVE rule packs are also released on their own, apart from the binary and the chart, so a new pack reaches
you without a FastWAF upgrade. A rule pack release is the tag `rules-vMAJOR.MINOR.PATCH` (for example `rules-v1.2.0`);
its version is independent of the FastWAF version. Each one has

- a GitHub release with `fastwaf-rules-<version>.tar.gz`, its `.sha256` and its `.sigstore.json` bundle (contents
  as in [Rule pack](#rule-pack));
- the OCI artifact `ghcr.io/frans-hub-io/fastwaf-rules:<version>` with the same archive, signed with cosign and carrying
  build provenance.

The signing job waits for the `release` environment, like the image job. The signing identity is the workflow `rules-release.yml` at the tag. Verify the archive as above with another identity:

```sh
RULES_VERSION=1.2.0
RULES_IDENTITY="https://github.com/frans-hub-io/fastwaf/.github/workflows/rules-release.yml@refs/tags/rules-v${RULES_VERSION}"

sha256sum -c fastwaf-rules-${RULES_VERSION}.tar.gz.sha256

cosign verify-blob \
  --bundle fastwaf-rules-${RULES_VERSION}.tar.gz.sigstore.json \
  --certificate-identity "$RULES_IDENTITY" \
  --certificate-oidc-issuer "$ISSUER" \
  fastwaf-rules-${RULES_VERSION}.tar.gz
```

To verify and fetch the OCI artifact instead:

```sh
cosign verify \
  --certificate-identity "$RULES_IDENTITY" \
  --certificate-oidc-issuer "$ISSUER" \
  ghcr.io/frans-hub-io/fastwaf-rules:${RULES_VERSION}

oras pull ghcr.io/frans-hub-io/fastwaf-rules:${RULES_VERSION}
```

### Use a newer pack with an installed chart

The [rule feed](rule-feed.md) does this for you and is on by default. This section is for clusters that take packs by hand.

The controller installs the packs of its own version as `FastWafRuleSet` objects. To run a newer pack without upgrading
FastWAF, set `cvePacks.source: external` for the chart, so that the controller writes no packs and the feed is off, and apply the objects made
from the release. This works offline once the archive is on a machine that can reach the cluster:

```sh
tar -xzf fastwaf-rules-${RULES_VERSION}.tar.gz

fastwaf migrate config-maps --file fastwaf-rules-${RULES_VERSION}/cve \
  --namespace fastwaf-system --default-packs \
  | kubectl apply --server-side --force-conflicts -f -
```

`--default-packs` adds the label `fastwaf.franshub.io/default-pack: "true"`, which makes a pack of the FastWAF namespace apply
to every policy. Everything else about the packs (per-policy opt-out, `cvePacks.default`,
`cvePacks.referenceGrantNamespaces`) stays as it was. The packs installed before the switch stay in force until you replace
or delete them, so there is no gap. A pack that does not load shows `Accepted=False` in its own status and keeps the last
good version in force; the policy status shows which version applies (`status.virtualPatchPacks`). With
`cvePacks.source: builtin` the controller updates the packs it installed to its own version again; delete the objects you
created yourself first.

## How new CVE rules arrive

A CVE rule is written only after the vendor's advisory is public, and the same rule goes to both editions at the same time.
Clusters with the [rule feed](rule-feed.md) install it at their next check, within six hours. It counts for 24 hours and then
blocks.

- **Monthly:** new and updated rules are released in the next monthly rule pack.
- **Out of band:** a rule is released as soon as it passes review and testing when the vulnerability is being
  exploited, or when it is critical, reachable over HTTP without authentication in a covered product, and the
  advisory or a public proof of concept shows the request shape. The target for such a rule is 72 hours from the
  advisory. This is a target, not a contractual commitment.
- **Changelog:** each rule pack release lists the rule ids it adds or changes under "Rule updates".
- **Retirement:** shipped rules carry a review date and are not removed while supported versions of the product
  are still affected.

## Binaries and the checksum file

`SHA256SUMS` lists every release asset except the signature bundles, and is signed with the same identity as every
other release artifact. Download `SHA256SUMS`, `SHA256SUMS.sigstore.json` and the assets you need into one directory,
verify the signature of the checksum file first, then the assets against it:

```sh
VERSION=0.6.0
cosign verify-blob \
  --bundle SHA256SUMS.sigstore.json \
  --certificate-identity "https://github.com/frans-hub-io/fastwaf/.github/workflows/release.yml@refs/tags/v${VERSION}" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  SHA256SUMS

sha256sum --ignore-missing -c SHA256SUMS

gh attestation verify fastwaf_${VERSION}_linux_amd64.tar.gz --repo frans-hub-io/fastwaf
```

The binaries are static (musl) and carry no local build paths.

## What a failed check means

A failed signature or identity check means the artifact was not produced by the release workflow of this repository
at that tag. Do not run it. Report it as described in [`SECURITY.md`](https://github.com/frans-hub-io/fastwaf/blob/main/SECURITY.md).

## Versions and the changelog

Releases follow semantic versioning; the changelog (`CHANGELOG.md`) lists user-visible changes per version, and the
GitHub release notes are taken from it. The API of the objects is `v1beta1`: fields may be added in a minor
version; what needs new manifests gets a new API version. See [Upgrades](upgrades.md) for the upgrade procedure.
