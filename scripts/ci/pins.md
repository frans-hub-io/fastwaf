# Pinned actions and tools

Every third-party action in `.github/workflows/` is pinned by its full commit SHA. The tag is recorded here and
nowhere else (workflow files carry no comments). `scripts/ci/check-pins.sh` fails when a workflow uses an action that
is not pinned by a 40-character SHA or whose SHA is missing from this table; CI runs it on every change.

Rules for every entry:

- the pinned release is at least 14 days old when it is added;
- a tool is downloaded only through `scripts/ci/tools.sh`, which verifies a SHA-256 checksum before it installs anything;
- a bump changes the workflow or script, this table and the release date in one change.

Dates are the release publication dates reported by the GitHub API when the pin was chosen (2026-12-13).

## Actions

| Action | Tag | Commit | Released | Used in |
|---|---|---|---|---|
| `actions/checkout` | v7.0.1 | `3d3c42e5aac5ba805825da76410c181273ba90b1` | 2026-07-20 | all workflows |
| `actions/cache` (`restore`, `save`) | v6.1.0 | `55cc8345863c7cc4c66a329aec7e433d2d1c52a9` | 2026-06-26 | ci, fuzz, kind, scheduled |
| `actions/upload-artifact` | v7.0.2 | `cf430e030ddbb5b0abf93d22962f4752f3646cd9` | 2026-10-07 | docs, fuzz, kind, release, rules-release, scheduled |
| `actions/download-artifact` | v8.0.2 | `9000827ccba6bdab643e8b6fd33ac0654aef8333` | 2026-10-07 | docs, kind, release, rules-release, scheduled |
| `azure/setup-helm` | v5.1.0 | `2f5e7bc67f1f9972ab16657bb795f36d8f04de0e` | 2026-11-09 | ci, kind, release |
| `docker/setup-buildx-action` | v4.4.1 | `f87e5991a6d7451dcb8d9637bfbc97413f497069` | 2026-09-16 | release |
| `docker/login-action` | v4.8.0 | `8aa5831fb8d48d8f76594c7ddde61ae58019f550` | 2026-11-05 | release |
| `docker/build-push-action` | v7.4.0 | `c3c9e263c25d99ce0380d002d59b67737d91b0dc` | 2026-09-15 | release |
| `sigstore/cosign-installer` | v4.1.4 | `881c63bd87e38389154debd8331404ce7ca8a3ab` | 2026-11-24 | release, rules-release |
| `anchore/sbom-action` (`download-syft`) | v0.24.4 | `dfcb83b97731532d72be422cbc51ee64adb6fd56` | 2026-11-23 | release |
| `actions/attest-build-provenance` | v4.2.2 | `4d101475d8b20a2381f78447822ac1eab6504dd8` | 2026-08-06 | release, rules-release |
| `actions/setup-python` | v7.1.0 | `6d4fd22b20465ccc0f7354476588e8df7c9ca0e0` | 2026-10-22 | docs |
| `cloudflare/wrangler-action` | v4.1.3 | `953926a2e2182532811c01a25e53647d93bf07c0` | 2026-09-24 | docs |

## Tools installed by the actions above

| Tool | Version | Released | Installed by |
|---|---|---|---|
| Helm | v3.22.1 | 2026-10-15 | `azure/setup-helm` (`version` input) |
| cosign | v3.1.6 | 2026-11-25 | `sigstore/cosign-installer` (`cosign-release` input) |
| syft | v1.57.2 | 2026-11-16 | `anchore/sbom-action/download-syft` (`syft-version` input) |
| mkdocs-material | 9.8.0 | 2026-10-24 | `pip install` in the docs workflow (`MKDOCS_MATERIAL_VERSION`) |
| wrangler | 4.157.0 | 2026-11-03 | `cloudflare/wrangler-action` (`wranglerVersion` input) |

## Tools installed by `scripts/ci/tools.sh`

| Tool | Version | Released | SHA-256 of the downloaded file | Where the checksum comes from |
|---|---|---|---|---|
| cargo-deny | 0.22.2 | 2026-11-27 | `9f831cfb5d03a5093c0810091a7bd3b5e4724a1288cbe5718d8ce8cef2590adf` | published `.sha256` asset, matches |
| cargo-vet | 0.10.4 | 2026-11-18 | `e367f8ac156208711511274abab0c309e19ed0f11ef2bbe8a7b0294f824cb032` | published `sha256.sum`, matches (linux-gnu build; 0.10.5 of 2026-12-11 is younger than 14 days) |
| cargo-audit | 0.23.0 | 2026-11-10 | `4f01c74ed84b2dffd0b1d37012a62cdf2a92c96e25bdf8eec7fcc0d4d3eb7811` | computed on first download (no checksum published) |
| cargo-zigbuild | 0.24.1 | 2026-11-04 | `f09b180a517af0e4dd4bffc921bb88e5ab705452a9dd948c61e489b3020c68c2` | published `sha256.sum`, matches |
| Zig | 0.17.1 | see Dockerfile | `3581863e3cbcfd0fce0efc682ce7e9e93da96668a977791d356a26d2a7e9b17a` | same value as `ZIG_SHA256_AMD64` in the Dockerfile, matches the download |
| kubeconform | v0.8.0 | 2026-06-04 | `9bc2bffbf71f261128533edaf912153948b7ff238f9a531ae6d34466ec287883` | published `CHECKSUMS`, matches |
| go-ftw | v2.7.0 | 2026-11-24 | `c2dfdbe87b3aa6d939a8718c7630deeee6b437b442acd82b4b5b2421fdaacbe8` | published `ftw-checksums.txt`, matches |
| Envoy | v1.40.2 | 2026-10-27 | `1d64506e25c1844f146162ddb2ece7010fa4e784faddb40a079021491f1f03cc` | published `checksums.txt.asc` (the PGP signature itself is not verified), matches |
| Traefik | v3.7.20 | 2026-11-23 | `389736d8b121d4d41e044294df03ba4d8fe4ea3744e38ae270c10fbdaab8e10a` | published `traefik_v3.7.20_checksums.txt`, matches |
| kind | v0.33.0 | 2026-08-26 | `aee6151561422756b764a4ae28e7f44cda5af5a9eead3cc9985112b1de8d8e0d` | computed; same value as the earlier spike pin |
| oras | v1.4.0 | 2026-11-17 | `d8e1dce2fd8ce996f1d901845b688eb0cf505a6082897606f053825bb47935d1` | published `oras_1.4.0_checksums.txt`, matches (the PGP signature itself is not verified) |
| actionlint | v1.7.12 | 2026-03-30 | `8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8` | published `actionlint_1.7.12_checksums.txt`, matches |

Only linux x86_64 builds are pinned: every job runs on `ubuntu-24.04`, and the arm64 binary is cross-built with Zig.

## Data the CI downloads that is pinned elsewhere

- The API server, etcd and the definitions of Gateway API, Envoy Gateway, kgateway, Istio and Traefik for the API server suites (`tests/apiserver/fetch.sh`).
- CRS v4.31.0 test data (`scripts/ftw/README.md`) and the Kubernetes and CRD schemas (`scripts/chart-check.sh`) carry their own commit or checksum pins.
- Base images are pinned by digest in the `Dockerfile` and refreshed by Renovate (`renovate.json`).

## Updating

1. Pick a release that is at least 14 days old (`gh api repos/OWNER/REPO/releases`).
2. Resolve the tag to a commit: `git ls-remote https://github.com/OWNER/REPO.git refs/tags/TAG 'refs/tags/TAG^{}'`; use the dereferenced line when there is one.
3. For a tool: download the file, compare it with the published checksum, then change the URL and checksum in `scripts/ci/tools.sh`.
4. Edit this table and run `scripts/ci/check-pins.sh`.
5. Renovate opens the pull requests for actions and base images; they fail `check-pins.sh` until this table is updated in the same pull request.
