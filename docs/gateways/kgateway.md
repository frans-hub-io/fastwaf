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

## Limitations

- kgateway's `ext_proc` has no shadow mode: `shadow: true` runs inline in monitor mode (with a warning).
- A route-rule `sectionName` is not expressed: the `TrafficPolicy` covers the whole route (the data plane still applies the
  policy per effective merge). Reported as `glue.sectionNameWidened`.
- Active health checks cannot target the data-plane admin port; only passive outlier detection is configured.
- The controller emits a warning for any `GatewayExtension` that points at the FastWAF data plane without `failOpen`.

## Troubleshooting

| Symptom | Likely cause and fix |
|---|---|
| Attacks pass when the data plane is down | a `GatewayExtension` without `failOpen`; the controller warns about it |
| `GatewayExtension` rejected for cross-namespace backend | `ReferenceGrant` `fastwaf-glue` missing or lists the wrong namespace; check the controller logs and `kubectl get referencegrant -n fastwaf-system` |
| Requests `unmapped` | the route is not attached with the generated `TrafficPolicy`; `kubectl get trafficpolicy -n <ns>` and check its `targetRefs` and status |
| 413 for bodies above 1 MiB | a user `ListenerPolicy` replaced the generated one; raise `perConnectionBufferLimitBytes` |
