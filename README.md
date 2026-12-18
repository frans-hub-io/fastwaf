# FastWAF

A web application firewall for Kubernetes [Gateway API](https://gateway-api.sigs.k8s.io/), written in Rust.

FastWAF protects HTTP services at the gateway; for gRPC it applies path, header, limit and rate-limit rules but does
not decode messages (see [what it does not inspect](docs/concepts/limits.md)). It builds a positive security model from your
OpenAPI specifications, applies OWASP Core Rule Set signatures translated to a native rule format, and
is configured with one Kubernetes object, `FastWafPolicy`.

- API-first: import Swagger 2.0, OpenAPI 3.0 and 3.1; unknown endpoints, wrong types and bad bodies are caught.
- CRS v4.31.0 signatures, paranoia levels 1 to 4, anomaly scoring, type-aware scanning.
- Works with Envoy Gateway, kgateway, Istio and Traefik; the controller writes the gateway configuration for you.
- Data plane without Kubernetes API access and without egress; fail closed by default.
- Prometheus metrics, JSON audit log, Grafana dashboard. Request-side only in Community: see
  [what FastWAF does not inspect](docs/concepts/limits.md).

## How it works

```mermaid
flowchart LR
    C[Client] --> G[Gateway<br/>Envoy Gateway / kgateway / Istio / Traefik]
    G -- ext_proc or forward-auth --> D[FastWAF data plane]
    D -- allow / block --> G
    G --> B[Backend]
    P[FastWafPolicy<br/>HTTPRoute, Gateway] --> K[FastWAF controller]
    K -- writes gateway glue --> G
    K -- compiled snapshots, mTLS --> D
```

The gateway asks the data plane about every request. The controller watches `FastWafPolicy`, routes and
ConfigMaps, compiles policies into snapshots, pushes them to every data-plane pod and generates the
gateway objects that make the gateway call FastWAF.

## Quick start

Requirements: Kubernetes 1.33 or newer, Gateway API v1.7 CRDs, and one supported gateway.

```sh
# 1. Gateway API CRDs and Envoy Gateway
kubectl apply --server-side -f https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.7.0/standard-install.yaml
helm install eg oci://docker.io/envoyproxy/gateway-helm --version v1.10.0 \
  --namespace envoy-gateway-system --create-namespace

# 2. FastWAF, allowing only the Envoy Gateway proxies to call the data plane
helm install fastwaf oci://ghcr.io/frans-hub-io/charts/fastwaf --version 0.1.1 --namespace fastwaf-system --create-namespace \
  --set-json 'networkPolicy.gatewaySelectors=[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"envoy-gateway-system"}},"podSelector":{"matchLabels":{"app.kubernetes.io/managed-by":"envoy-gateway"}}}]'

# 3. A policy for your Gateway (monitor mode first)
kubectl apply -f - <<'YAML'
apiVersion: fastwaf.franshub.io/v1alpha1
kind: FastWafPolicy
metadata:
  name: shop-baseline
  namespace: shop
spec:
  targetRefs:
    - group: gateway.networking.k8s.io
      kind: Gateway
      name: shop-gateway
  defaults:
    mode: monitor
YAML
```

The full walk-through, including a test Gateway and how to verify a block, is in
[docs/getting-started/install.md](docs/getting-started/install.md).

## Documentation

The documentation site is at <https://fastwaf.franshub.io/>.

| | |
|---|---|
| [Getting started](docs/getting-started/install.md) | Install, first policy, verify a block, uninstall |
| [Concepts](docs/concepts/architecture.md) | Architecture, pipeline, positive model, scoring, request id, [limits](docs/concepts/limits.md) |
| [Gateways](docs/gateways/index.md) | What is generated for each gateway, limits, troubleshooting |
| [Reference](docs/reference/fastwafpolicy.md) | CRD fields, conditions, Helm values, metrics, audit log, CLI, rule format |
| [Operations](docs/operations/sizing.md) | Sizing, upgrades, observability, tuning, security notes |
| [Editions](docs/editions.md) | Community and Enterprise |

The documentation is built with MkDocs Material: `mkdocs serve` from the repository root.

## Editions

**Community** (Apache-2.0) protects traffic completely: signatures, the positive model from OpenAPI,
virtual patches, limits, local rate limiting, observability. **Enterprise** adds remote specification
sources, response and data-leak protection, distributed rate limiting, feeds, SIEM export and a
management layer, through an offline license file. See [Editions](docs/editions.md).

## License

Apache License 2.0, see [LICENSE](LICENSE). The signature rules are translated from the
[OWASP Core Rule Set](https://github.com/coreruleset/coreruleset) v4.31.0, which is Apache-2.0
(Copyright Trustwave and contributors, and the CRS project); see
[rules/crs/v4.31.0/NOTICE](rules/crs/v4.31.0/NOTICE). Third-party attributions are in [NOTICE](NOTICE); the image carries LICENSE and NOTICE under `/usr/share/doc/fastwaf/`.

## Security and contact

Report vulnerabilities privately, see [SECURITY.md](SECURITY.md). Contact: info@franshub.io.
