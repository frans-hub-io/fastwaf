# Install

This page installs FastWAF on a clean cluster. Envoy Gateway is the recommended gateway; the same
steps work for the others, see [Gateways](../gateways/index.md).

## Requirements

| Component | Supported |
|---|---|
| Kubernetes | 1.33 or newer; the CNI must enforce NetworkPolicy (otherwise the policies FastWAF ships are inert) |
| Gateway API | v1.7 CRDs (standard channel) |
| Gateway | Envoy Gateway 1.10 (recommended), kgateway 2.5, Istio 1.32 or Traefik 3.7 |
| Helm | 3.x |
| Optional | cert-manager (internal mTLS certificates; otherwise Helm generates them), Prometheus Operator, Grafana |

## 1. Gateway API CRDs

```sh
kubectl apply --server-side -f https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.7.0/standard-install.yaml
```

## 2. A gateway

Envoy Gateway. Its chart bundles an older copy of the Gateway API CRDs (v1.6.1), and Gateway API v1.7.0 ships a
`ValidatingAdmissionPolicy` that refuses to downgrade them ("Installing CRDs with version before v1.7.0 is prohibited by
default"), so a plain `helm install` of the chart fails. Apply only the Envoy Gateway CRDs from the chart, then install
the chart without its CRDs:

```sh
helm pull oci://docker.io/envoyproxy/gateway-helm --version v1.10.0 --untar --untardir eg-chart
kubectl apply --server-side -f eg-chart/gateway-helm/charts/crds/crds/generated/
helm install eg ./eg-chart/gateway-helm --namespace envoy-gateway-system --create-namespace \
  --skip-crds --set crds.enabled=false --wait --timeout 5m
```

Then a namespace, the `GatewayClass` and a `Gateway`:

```sh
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
```

Other gateways: install them as their own documentation describes, then create a `Gateway` of their class. If
their chart also bundles Gateway API CRDs, skip those and keep the v1.7.0 CRDs from step 1.
The controller discovers the gateway kind from the `GatewayClass` controller name and from the presence of
the gateway's CRDs (`gateways.*: auto`).

## 3. FastWAF

The chart requires `networkPolicy.gatewaySelectors`: the namespaces and pod labels of the gateway proxies that
may call the data plane. The install fails when the list is empty, so the data plane is never open to every
namespace by accident.

Pick the selector for your gateway:

| Gateway | Namespace of the proxies | Proxy pod labels |
|---|---|---|
| Envoy Gateway | `envoy-gateway-system` | `app.kubernetes.io/managed-by: envoy-gateway` |
| kgateway | the namespace of the `Gateway` | `gateway.networking.k8s.io/gateway-name: <gateway>` |
| Istio | the namespace of the `Gateway` | `gateway.networking.k8s.io/gateway-name: <gateway>` |
| Traefik | the namespace of the Traefik Deployment | `app.kubernetes.io/name: traefik` |

Install FastWAF 0.2.0. The chart is published as an OCI artifact at
`oci://ghcr.io/frans-hub-io/charts/fastwaf`, the Community image as `docker.io/franshub/fastwaf:0.2.0` and
`ghcr.io/frans-hub-io/fastwaf:0.2.0`. Verify the chart signature with
[cosign](https://docs.sigstore.dev/cosign/system_config/installation/) 3.x before you install it (cosign 2.x does not
find the signature; details in [Releases and verification](../operations/releases.md)):

```sh
VERSION=0.1.4
cosign verify \
  --certificate-identity "https://github.com/frans-hub-io/fastwaf/.github/workflows/release.yml@refs/tags/v${VERSION}" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  ghcr.io/frans-hub-io/charts/fastwaf:${VERSION}
```

The image can be verified the same way, with `ghcr.io/frans-hub-io/fastwaf:${VERSION}` as the last argument.

Check the labels on your own proxy pods (`kubectl get pods -n <namespace> --show-labels`), then install.
For Envoy Gateway:

```sh
helm install fastwaf oci://ghcr.io/frans-hub-io/charts/fastwaf --version 0.2.0 --namespace fastwaf-system --create-namespace \
  --set-json 'networkPolicy.gatewaySelectors=[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"envoy-gateway-system"}},"podSelector":{"matchLabels":{"app.kubernetes.io/managed-by":"envoy-gateway"}}}]'
```

For other gateways replace the two selectors with the values from the table. The list may hold several peers.

```sh
kubectl -n fastwaf-system rollout status deployment/fastwaf-controller
kubectl -n fastwaf-system rollout status deployment/fastwaf-dataplane
```

Data-plane pods become Ready only after the leader controller has pushed the first snapshot. Until then the
Deployment is not Available; this is expected on first start.

Allow Prometheus to scrape both components with `networkPolicy.metricsFrom` if you use monitoring; see
[Observability](../operations/observability.md).

## Helm values you will change first

| Value | Why |
|---|---|
| `networkPolicy.gatewaySelectors` | required, see above |
| `controller.config.gateways.<gateway>` | `"off"` for gateways you do not use (removes their RBAC) |
| `controller.config.watchNamespaces` | limit the controller to some namespaces; glue write rights then follow `controller.config.glueNamespaces` (default: the same namespaces) |
| `dataplane.replicas`, `dataplane.resources` | see [Sizing](../operations/sizing.md) |
| `metrics.serviceMonitor.enabled`, `metrics.prometheusRule.enabled` | monitoring |
| `edition`, `license.existingSecret` | Enterprise, see [Editions](../editions.md) |

The complete list is in [Helm values](../reference/helm-values.md).

## Next

[Create your first policy](first-policy.md).
