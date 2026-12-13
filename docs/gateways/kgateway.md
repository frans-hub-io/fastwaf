# kgateway

Tested with kgateway 2.5 and Gateway API v1.7.

## Prerequisites

- kgateway CRDs: `GatewayExtension`, `TrafficPolicy`, `ListenerPolicy`, `BackendConfigPolicy`.
- `networkPolicy.gatewaySelectors`: the namespace of the `Gateway` and the label
  `gateway.networking.k8s.io/gateway-name: <gateway>` (check the labels of your proxy pods).
- A **ReferenceGrant** for every namespace whose `GatewayExtension` references the data-plane Service in
  `fastwaf-system`. The controller writes and maintains it (`fastwaf-glue`); do not delete it.

## What the controller generates

Per policy, in the policy's namespace:

```yaml
apiVersion: gateway.kgateway.dev/v1alpha1
kind: GatewayExtension
metadata: {name: fastwaf-orders-api, namespace: shop}
spec:
  extProc:
    grpcService:
      backendRef: {name: fastwaf-dataplane, namespace: fastwaf-system, port: 9002}
    failOpen: false
    messageTimeout: 200ms
    processingMode:
      requestHeaderMode: SEND
      responseHeaderMode: SKIP
      requestBodyMode: BUFFERED_PARTIAL
      responseBodyMode: NONE
      requestTrailerMode: SKIP
      responseTrailerMode: SKIP
    requestAttributes: [xds.route_metadata, source.address]
    allowProcessingModeOverride: true
---
apiVersion: gateway.kgateway.dev/v1alpha1
kind: TrafficPolicy
metadata: {name: fastwaf-orders-api, namespace: shop}
spec:
  targetRefs:
    - {group: gateway.networking.k8s.io, kind: HTTPRoute, name: orders}
  extProc:
    extensionRef: {name: fastwaf-orders-api}
```

Per Gateway: a `ListenerPolicy` with `perConnectionBufferLimitBytes` (the kgateway default is 1 MiB; the glue raises
it to the largest `maxBodyBytes` + 1 MiB) and request-id settings (`generateRequestId: true`,
`preserveExternalRequestId: false`). Per installation: a `BackendConfigPolicy` on the data-plane Service with passive
outlier detection.

The fail mode and the response header mode are written explicitly because kgateway's defaults are
`failure_mode_allow: true` and `SEND` for response headers. Leaving them out makes the WAF fail open and costs about 22 %
of throughput on simple GET requests in measurements.

## Client IP

By default FastWAF uses the address of the connection that Envoy accepted. Behind a load balancer or CDN, configure
client IP detection on the `ListenerPolicy`; FastWAF reads the result from `source.address`
([Client IP](../concepts/client-ip.md)). Use **one** of the trusted-hops and trusted-CIDRs settings:

```yaml
apiVersion: gateway.kgateway.dev/v1alpha1
kind: ListenerPolicy
metadata: {name: edge, namespace: infra}
spec:
  targetRefs:
    - {group: gateway.networking.k8s.io, kind: Gateway, name: edge}
  default:
    perConnectionBufferLimitBytes: 5242880
    httpSettings:
      xffNumTrustedHops: 1
      useRemoteAddress: true
```

```yaml
  default:
    httpSettings:
      xffTrustedCIDRs: [198.51.100.0/24]
      useRemoteAddress: true
```

For PROXY protocol:

```yaml
  default:
    proxyProtocol: {}
```

When you write a `ListenerPolicy` yourself, the controller does not write its own (warning `glue.userPolicyPresent`).
Carry over the buffer limit and the request id settings from [What the controller generates](#what-the-controller-generates).
Leave `clientIp` in the FastWAF configuration empty for this gateway; do not trust hops by count in both places.

## TLS to the data plane

kgateway uses a `BackendConfigPolicy` for TLS to the data plane. This is not yet verified on kind for the ext_proc
cluster; see [TLS between the gateway and the data plane](../operations/gateway-tls.md#kgateway).

## Limitations

- kgateway's `ext_proc` has no shadow mode: `shadow: true` runs inline in monitor mode (with a warning).
- A route-rule `sectionName` is not expressed: the `TrafficPolicy` covers the whole route (the data plane still applies the
  policy per effective merge). Reported as `glue.sectionNameWidened`.
- Active health checks cannot target the data-plane admin port; only passive outlier detection is configured.

## Your own GatewayExtensions

kgateway sets `extProc.failOpen: true` when the field is left out. A `GatewayExtension` you write yourself that sends
`ext_proc` to the data plane without `failOpen: false` lets requests through uninspected while the data plane is
unreachable, or while a data-plane pod has no snapshot (`snapshot.noSnapshotAction: gateway`, the default). The
controller checks for such extensions on every pass (at least every `reconcile.resyncSeconds`):

- It reads the `GatewayExtension` and `TrafficPolicy` objects it did not write in the namespaces where it may read
  gateway configuration: every namespace for a cluster-wide controller, the glue namespaces (`glueNamespaces`, or
  `watchNamespaces`) otherwise. It needs no extra RBAC for this. Objects labelled with its own installation id are
  its own glue and are skipped.
- An extension is checked when its `extProc` or `extAuth` `grpcService.backendRef` is the data-plane Service
  (name, namespace and gRPC port, 9002 by default). It is reported when it fails open (`extProc.failOpen` true or
  left out; `extAuth.failOpen: true`, since kgateway's `extAuth` default is `false`) and a `TrafficPolicy` that
  attaches it covers traffic whose effective FastWAF policy is `failClosed`, or no FastWAF policy covers that
  traffic. A `failOpen: true` extension in front of routes whose policies are all `failOpen` is not reported.
- The API server fills in the CRD default, so in a cluster an extension without the field reads as `failOpen: true`.
  `fastwaf glue` and `fastwaf compile` read the files as written and report a missing `failOpen` in every case.

Where it shows:

- On each affected policy, for the Gateway concerned: condition `fastwaf.franshub.io/GatewayFailMode=False` with
  reason `GatewayFailOpen`, and a `glue.userExtensionFailOpen` entry in `status.warnings`. `Programmed` is not changed.
- A `Warning` Event with reason `GatewayFailOpen` on the `GatewayExtension` and on each affected policy.
- The metric `fastwaf_controller_fail_open_extensions{gateway="kgateway",filter="ext_proc"}` (or `ext_authz`): the
  number of reported extensions. Alert on it being above 0.
- `fastwaf glue` lists it under the manual steps, and `fastwaf compile` prints it as a warning and in the JSON report
  (`failOpenExtensions`), when the input files contain such a `GatewayExtension`.

```sh
kubectl get events -A --field-selector reason=GatewayFailOpen
```

Fix it by setting `failOpen: false` in the extension, or by attaching a `FastWafPolicy` to the route and letting the
controller write the glue. Extensions attached with `targetSelectors` are reported without the policies they affect
(the controller does not resolve label selectors). Extensions in namespaces the controller does not read are not
checked.

## Troubleshooting

| Symptom | Likely cause and fix |
|---|---|
| Attacks pass when the data plane is down | a `GatewayExtension` of your own without `failOpen: false`; look for the `GatewayFailOpen` condition and Events, see [Your own GatewayExtensions](#your-own-gatewayextensions) |
| `GatewayExtension` rejected for cross-namespace backend | `ReferenceGrant` `fastwaf-glue` missing or lists the wrong namespace; check the controller logs and `kubectl get referencegrant -n fastwaf-system` |
| Requests `unmapped` | the route is not attached with the generated `TrafficPolicy`; `kubectl get trafficpolicy -n <ns>` and check its `targetRefs` and status |
| 413 for bodies above 1 MiB | a user `ListenerPolicy` replaced the generated one; raise `perConnectionBufferLimitBytes` |
