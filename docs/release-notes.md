# Release notes

## 0.1.1

Published as `docker.io/franshub/fastwaf:0.1.1` and `ghcr.io/frans-hub-io/fastwaf:0.1.1`; Helm chart `fastwaf` 0.1.1.

The same code as 0.1.0, released again because the 0.1.0 release pipeline did not sign the Helm chart and stopped
before the GitHub release. Install 0.1.1; the 0.1.0 images on Docker Hub and GHCR stay as they are.

- **Release workflow.** The chart job logs Docker into GHCR, so cosign can push the chart signature. See
  [Releases and verification](operations/releases.md).

## 0.1.0

The first release of FastWAF, a web application firewall for the Kubernetes Gateway API.

Highlights:

- **Gateways.** Envoy Gateway, kgateway, Istio and Traefik, plus Gateway API v1.7 `ExternalAuth`; the controller writes
  the gateway configuration that makes the gateway call the data plane, with mutual TLS between them. See
  [Gateways](gateways/index.md). `GRPCRoute` targets on Envoy Gateway and route-level targets on Istio are not
  supported yet.
- **Detection.** OWASP Core Rule Set v4.31.0 signatures translated to a native rule format, paranoia levels 1 to 4,
  anomaly scoring, and a native SQL injection and XSS detector. See
  [Signatures and paranoia levels](concepts/signatures.md) and [Scoring](concepts/scoring.md).
- **Positive model.** Swagger 2.0, OpenAPI 3.0 and 3.1 specifications in `monitor`, `enforce-known` or `strict` mode;
  sources are ConfigMap, inline and `file` in Community, and `url`, `git` and `oci` in Enterprise. See
  [Positive model from OpenAPI](concepts/positive-model.md) and [OpenAPI extensions](reference/openapi-extensions.md).
- **CVE rule packs.** Packs for Strapi, Spring, Next.js, WordPress, Drupal and GitLab, delivered by the chart apart from
  the binary and on by default. See [CVE rule packs](concepts/cve-packs.md).
- **Rate limits.** Local rate limits per client address, route or both: 429 with `Retry-After`, counted per data-plane
  pod.
- **Migration.** `fastwaf migrate ingress-nginx` translates ModSecurity annotations and ConfigMap keys into
  `FastWafPolicy` objects and reports what it did not translate. See
  [Migrating from ingress-nginx](operations/migrate-ingress-nginx.md).
- **Operations.** One Helm chart with a values schema, cert-manager or Helm certificates, NetworkPolicy, a restricted
  Pod Security profile, data-plane autoscaling, Prometheus metrics, a JSON audit log with a request id that also appears
  in the block response, a Grafana dashboard, and OTLP traces and logs. See
  [Observability](operations/observability.md) and [Sizing and limits](operations/sizing.md).
- **Console (Enterprise).** A read-only management console for one cluster behind `console.enabled`. See
  [Console](operations/console.md). Not in 0.1: multi-cluster overview, change approval, SIEM export and compliance
  evidence.
- **Licensing.** Community is Apache-2.0. Enterprise is activated by an offline signed license file, verified locally by
  the controller only, with no phone-home; an expired license freezes Enterprise settings and never weakens
  protection. See [Editions](editions.md).
- **Signed releases.** Keyless cosign signatures for images, the Helm chart and the rule pack, SPDX and CycloneDX SBOMs,
  build provenance and a signed checksum file. Multi-arch (amd64, arm64) distroless, non-root images.

Not inspected in 0.1: gRPC message bodies, WebSocket frames after the handshake, response bodies, layer 3 and 4 DDoS,
bots. See [What FastWAF does not inspect](concepts/limits.md).

On the waf-comparison-project legitimate corpus the default profile still blocks more than the 1 % target; the numbers,
method and known false positives are in [False positives on browser traffic](benchmarks/false-positives.md).

Known issue: when one Helm upgrade rolls the console and the data plane together, the new collector does not open a
session to a data-plane pod that is already draining, so the console records one gap per old pod and misses the
decisions counted during its drain window. Traffic and enforcement are not affected. Upgrading the data plane on its
own drains cleanly.

### Upgrading

See [Upgrades](operations/upgrades.md). The `FastWafPolicy` API is `v1alpha1` and may change between minor versions
until it is promoted. The full list of changes is in
[CHANGELOG.md](https://github.com/frans-hub-io/fastwaf/blob/main/CHANGELOG.md).
