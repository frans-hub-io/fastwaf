# FastWafProxyConfig reference

| Property | Value |
|---|---|
| API group and version | `fastwaf.franshub.io/v1alpha1` |
| Kind | `FastWafProxyConfig` (plural `fastwafproxyconfigs`, short name `fwpc`) |
| Scope | Namespaced |
| Categories | `fastwaf` |
| `kubectl get` columns | Replicas, Service, Age |

`FastWafProxyConfig` sets the replicas, resources and Service type of the proxies of a Gateway. Another object names
it:

| Named by | Applies to |
|---|---|
| `spec.parametersRef` of a GatewayClass, with `namespace` | every Gateway of the class; may also set `maxima` |
| `spec.infrastructure.parametersRef` of a Gateway, from the Gateway's namespace | that Gateway |

Fields a Gateway's configuration does not set keep the value of the class configuration, then the chart defaults
`gateway.proxy.replicas`, `serviceType` and `resources`. The chart sets the class reference with
`gateway.parametersRef`.

## Maxima

`gateway.tenancy.proxyMaxima` holds the platform's maxima. A class configuration may lower them with `maxima`; a value
above the platform's has no effect. Both configurations must stay within them.

| Value | Bounds | Default |
|---|---|---|
| `replicas` | `replicas` | `10` |
| `cpu` | `resources.limits.cpu` | `4` |
| `memory` | `resources.limits.memory` | `4Gi` |
| `serviceTypes` | `service.type` | `[ClusterIP]`; the type the chart sets is always allowed |

## spec

| Field | Type | Constraints | Description |
|---|---|---|---|
| `replicas` | integer | 1 to the maximum | Proxies of each Gateway. |
| `resources.requests.cpu`, `.memory` | quantity | at most the limit | |
| `resources.limits.cpu`, `.memory` | quantity | at most the maximum | Must be set, here or in a less specific level, when the resource has a maximum. |
| `service.type` | string | `LoadBalancer`, `ClusterIP` | |
| `maxima.replicas`, `.cpu`, `.memory`, `.serviceTypes` | | class configuration only | See above. |

## When it is not valid

The object has no status. The object that names it reports `Accepted=False` with reason `InvalidParameters` and the
cause: the configuration does not exist, another kind is named, a value is not valid or above a maximum. Until it is
fixed, nothing about the data planes behind it changes: running proxies keep their snapshot and settings.

## Example

```yaml
apiVersion: fastwaf.franshub.io/v1alpha1
kind: FastWafProxyConfig
metadata:
  name: edge
  namespace: shop
spec:
  replicas: 4
  resources:
    limits:
      cpu: "2"
      memory: 2Gi
---
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata:
  name: edge
  namespace: shop
spec:
  gatewayClassName: fastwaf
  infrastructure:
    parametersRef:
      group: fastwaf.franshub.io
      kind: FastWafProxyConfig
      name: edge
  listeners:
    - name: http
      port: 80
      protocol: HTTP
```
