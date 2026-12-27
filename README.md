# FastWAF

A web application firewall for Kubernetes [Gateway API](https://gateway-api.sigs.k8s.io/), written in Rust.

FastWAF protects HTTP services at the gateway (see also [what it does not inspect](docs/concepts/limits.md)). It builds a positive security model from your
OpenAPI specifications, applies OWASP Core Rule Set signatures translated to a native rule format, and
is configured with one Kubernetes object, `FastWafPolicy`.

- API-first: import Swagger 2.0, OpenAPI 3.0 and 3.1; unknown endpoints, wrong types and bad bodies are caught.
- CRS v4.31.0 signatures, paranoia levels 1 to 4, anomaly scoring, type-aware scanning.
- Bots with a browser challenge, failed logins, CSRF, uploaded files through your antivirus, and rules on country, network
  and TLS fingerprint.
- Callers reach only their own data: rules that compare the path, query or body with the verified token.
- Signed webhooks, scripts on payment pages (PCI DSS 6.4.3 and 11.6.1), token budgets for LLM APIs.
- GraphQL, gRPC, WebSocket and MCP inspection, response validation and data-loss prevention.
- `fastwaf watch` shows allowed and blocked requests live; `fastwaf apis` lists the endpoints seen in traffic; `fastwaf tune` proposes
  exclusions.
- Works with Envoy Gateway, kgateway, Istio and Traefik, or as a [gateway of its own](docs/gateway/index.md) (preview); the controller writes the gateway configuration for you.
- Data plane without Kubernetes API access and without egress; fail closed by default.
- Prometheus metrics, JSON audit log, Grafana dashboard.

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
specifications and rule sets, compiles policies into snapshots, pushes them to every data-plane pod and generates the
gateway objects that make the gateway call FastWAF.

## Quick start

Requirements: Kubernetes 1.33 or newer with a CNI that enforces NetworkPolicy, Helm 3, and one supported gateway. The
commands below install Gateway API v1.7.0, Envoy Gateway 1.10, a test `Gateway` and FastWAF with a policy in monitor
mode. The step-by-step version, with a backend, an OpenAPI document and how to verify a block, is
[Getting started](https://fastwaf.franshub.io/getting-started/install/)
([source](docs/getting-started/install.md)).

```sh
# 1. Gateway API CRDs
kubectl apply --server-side -f https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.7.0/standard-install.yaml

# 2. Envoy Gateway without the older Gateway API CRDs bundled in its chart
#    (the v1.7.0 CRDs refuse a downgrade, so a plain helm install fails)
helm pull oci://docker.io/envoyproxy/gateway-helm --version v1.10.0 --untar --untardir eg-chart
kubectl apply --server-side -f eg-chart/gateway-helm/charts/crds/crds/generated/
helm install eg ./eg-chart/gateway-helm --namespace envoy-gateway-system --create-namespace \
  --skip-crds --set crds.enabled=false --wait --timeout 5m

# 3. A test Gateway
kubectl create namespace shop
kubectl apply -f - <<'YAML'
apiVersion: gateway.networking.k8s.io/v1
kind: GatewayClass
metadata:
  name: eg
spec:
  controllerName: gateway.envoyproxy.io/gatewayclass-controller
---
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata:
  name: shop-gateway
  namespace: shop
spec:
  gatewayClassName: eg
  listeners:
    - name: http
      protocol: HTTP
      port: 80
      hostname: shop.example.com
YAML

# 4. FastWAF, allowing only the Envoy Gateway proxies to call the data plane
helm install fastwaf oci://ghcr.io/frans-hub-io/charts/fastwaf --version 0.4.0 --namespace fastwaf-system --create-namespace \
  --set-json 'networkPolicy.gatewaySelectors=[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"envoy-gateway-system"}},"podSelector":{"matchLabels":{"app.kubernetes.io/managed-by":"envoy-gateway"}}}]'

# 5. A policy for the Gateway (monitor mode first)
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

Next: add a route and an OpenAPI document ([First policy](https://fastwaf.franshub.io/getting-started/first-policy/)),
then [verify a block](https://fastwaf.franshub.io/getting-started/verify-block/). Verify the chart and image signatures
first in production, see [Releases and verification](https://fastwaf.franshub.io/operations/releases/).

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
virtual patches, response and data-leak protection, GraphQL, gRPC, WebSocket, MCP and LLM traffic,
IP reputation, adaptive layer-7 protection, rate limits and observability. **Enterprise** adds management:
a console with single sign-on, SIEM export, shared rate limits, an automatic rule feed and remote
specification sources, through an offline license file. See [Editions](docs/editions.md).

## License

Apache License 2.0, see [LICENSE](LICENSE). The signature rules are translated from the
[OWASP Core Rule Set](https://github.com/coreruleset/coreruleset) v4.31.0, which is Apache-2.0
(Copyright Trustwave and contributors, and the CRS project); see
[rules/crs/v4.31.0/NOTICE](rules/crs/v4.31.0/NOTICE). Third-party attributions are in [NOTICE](NOTICE); the image carries LICENSE and NOTICE under `/usr/share/doc/fastwaf/`.

## Security and contact

Report vulnerabilities privately, see [SECURITY.md](SECURITY.md). Contact: info@franshub.io.
