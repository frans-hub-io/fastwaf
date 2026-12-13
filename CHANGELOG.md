# Changelog

All notable changes to FastWAF are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the project follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html). The `FastWafPolicy` API is
`v1alpha1` and may change between minor versions until it is promoted.

## [Unreleased]

First public release, planned as 0.1.0.

### Added

- FastWAF controller and data plane: one Kubernetes object, `FastWafPolicy`, attaches to a Gateway or an HTTPRoute;
  the controller compiles policies into snapshots, pushes them to every data-plane pod over mutual TLS and writes the
  gateway configuration that makes the gateway call FastWAF. The data plane needs no Kubernetes API access and no egress.
- Gateway support: Envoy Gateway, kgateway, Istio and Traefik, with Gateway API v1.7 and Gateway API ExternalAuth.
- Positive security model from Swagger 2.0, OpenAPI 3.0 and 3.1 documents: unknown endpoints, wrong types and
  malformed bodies are caught, in `monitor`, `enforce-known` or `strict` mode.
- OWASP Core Rule Set v4.31.0 signatures translated to a native rule format, paranoia levels 1 to 4, anomaly scoring,
  type-aware scanning and an SQL injection and XSS detector.
- CVE rule packs for protected products (Strapi first), delivered by the Helm chart apart from the binary, on by
  default in `block`, with per-policy and per-installation switches (`virtualPatchDefaults`, `virtualPatchRefs`,
  `cvePacks.*`).
- Limits for body, headers, JSON and multipart input; local rate limiting; static rules and virtual patches;
  `failClosed` and `failOpen` per route.
- Observability: Prometheus metrics, JSON audit log with a request id that also appears in the block response,
  OpenTelemetry, a Grafana dashboard and go-ftw markers for the CRS regression tests.
- Helm chart with a values schema, internal certificates through cert-manager or Helm, NetworkPolicy, a restricted
  Pod Security profile and optional ServiceMonitor and PrometheusRule objects.
- Multi-arch (amd64, arm64) distroless, non-root container image `franshub/fastwaf` on Docker Hub and
  `ghcr.io/frans-hub-io/fastwaf` on GitHub Container Registry; static Linux binaries.
- Signed releases: keyless cosign signatures for images, the Helm chart (an OCI artifact) and the rule pack, SPDX and
  CycloneDX SBOMs, build provenance attestations and a signed checksum file. See
  [Releases and verification](docs/operations/releases.md).

[Unreleased]: https://github.com/frans-hub-io/fastwaf/commits/main
