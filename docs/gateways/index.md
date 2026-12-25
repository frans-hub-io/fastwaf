# Gateways

FastWAF supports four gateways and, for others, Gateway API `ExternalAuth`. The controller detects the gateway
kind from the `GatewayClass` controller name and writes the gateway-specific objects ("glue") that make the gateway
call the data plane.

| Gateway | Tested version | Call | Route-level policies | Notes |
|---|---|---|---|---|
| [Envoy Gateway](envoy-gateway.md) | 1.10 | ext_proc | HTTPRoute; GRPCRoute not yet | recommended; most complete |
| [kgateway](kgateway.md) | 2.5 | ext_proc | HTTPRoute (rule sections widened to the whole route) | cross-namespace data plane uses a ReferenceGrant; no shadow mode |
| [Istio](istio.md) | 1.32 | ext_proc (via `EnvoyFilter`) | HTTPRoute, GRPCRoute, single rules | one controller-owned `EnvoyFilter` per Gateway, shared by its routes |
| [Traefik](traefik.md) | 3.7 | forward-auth (HTTP) | HTTPRoute, attached with an `ExtensionRef` filter | request-only, about three times more costly per request than ext_proc |
| [ExternalAuth](external-auth.md) | Gateway API 1.7 | forward-auth (HTTP) | user-written filter | request-only; preview; not supported on Envoy Gateway 1.10; `forwardBody.maxSize` ≤ 65535 |

## What the controller always writes

- Names `fastwaf-<policy>` (truncated to 63 characters with a hash suffix when needed) and labels
  `app.kubernetes.io/managed-by: fastwaf`, `fastwaf.franshub.io/policy`, `fastwaf.franshub.io/policy-uid`.
  Objects in the policy's namespace carry an owner reference to the policy; others are cleaned up by label.
  Every object also carries `fastwaf.franshub.io/installation: <id>` (`installationId`, default: the controller
  namespace); cleanup deletes only objects with the controller's own id.
- An explicit **fail mode** (`failOpen: false` unless the effective policy says otherwise) and an explicit message timeout
  (`timeouts.messageTimeout`, default 200 ms).
- An explicit **body mode**, and where the gateway has a per-connection buffer, a buffer size of the largest
  `maxBodyBytes` plus 1 MiB headroom. Without this, Envoy Gateway's 32 KiB default answers 413 before FastWAF sees a request body.
  The buffer object belongs to the Gateway and is shared by every route on it, so route-level policies (often in
  other namespaces) raise it only up to a ceiling: the Gateway policy's `overrides.bodyLimits.maxBodyBytes` when set,
  otherwise the controller's `maxTenantBodyBytes` (default 4 MiB). A route-level policy that sets a larger
  `maxBodyBytes` reports `Programmed=False` with reason `BufferLimitTooSmall` naming the ceiling; the data plane
  still applies its own limit, and the gateway may reject bodies above the buffer before FastWAF sees them.
  A route-level policy is enough for the controller to write these Gateway-wide objects (on Envoy Gateway also the
  request id and gateway-local error settings, on kgateway the listener request id setting), even on a Gateway without
  a Gateway or listener policy. To keep those decisions with the Gateway owner, attach a Gateway-level policy (its
  `overrides.bodyLimits.maxBodyBytes` sets the ceiling) or limit which namespaces may attach routes (`allowedRoutes`).
- Response processing **off** unless an effective policy needs it (a response callout costs a lot of throughput).
- Processing-mode override, so that WebSocket upgrades work, see [Protocols](../concepts/protocols.md).
- A `ReferenceGrant` named `fastwaf-glue` (and `-2`, `-3`, ... after 16 entries, up to `fastwaf-glue-64`) in the
  FastWAF namespace, listing every namespace that holds glue that references the data-plane Service. The controller
  RBAC can change only these names.

The controller never edits objects it does not own. The one exception is Traefik `patch` mode, where it adds a
filter to your HTTPRoute rules.

## Objects owned by you

If you already have a policy object that the glue would otherwise create at Gateway level (an Envoy Gateway
`ClientTrafficPolicy`, a kgateway `ListenerPolicy`, or a `BackendTrafficPolicy` on the Gateway), the controller does not write
its own. It warns (`glue.userPolicyPresent`) and reports `BufferLimitTooSmall` if your buffer limit is lower than the
largest body limit. Set the buffer yourself to at least `maxBodyBytes` + 1 MiB.

## Client IP and TLS to the data plane

Two things depend on the gateway and are configured outside the policy:

- **Client IP.** By default FastWAF uses the gateway's peer and never trusts client headers. Behind a load balancer or
  CDN, set the gateway's own client IP detection or FastWAF's `clientIp` settings, in one place. See
  [Client IP](../concepts/client-ip.md) and the "Client IP" section of each gateway page.
- **TLS between the gateway and the data plane.** Mutual TLS on ports 9002 and 8081, with the support per gateway
  described in [TLS between the gateway and the data plane](../operations/gateway-tls.md).

| Gateway | Client IP | Mutual TLS to the data plane |
|---|---|---|
| Envoy Gateway | `ClientTrafficPolicy.clientIPDetection`, PROXY protocol | yes, through an Envoy Gateway `Backend` |
| kgateway | `ListenerPolicy` `xffNumTrustedHops`, `xffTrustedCIDRs`, PROXY protocol | `BackendConfigPolicy`; not yet verified on kind |
| Istio | `gatewayTopology` in `proxy.istio.io/config` | `mutual` or `istioMutual` |
| Traefik | PROXY protocol on the entry point, or a trusted header set in FastWAF | `forwardAuth.tls` |
| ExternalAuth | depends on the gateway | depends on the gateway |


```yaml
controller:
  config:
    gateways:
      istio: "off"      # auto (default), on, off
```

`auto` enables a gateway when its CRDs exist. `"off"` also removes its RBAC from the chart.

## Print the glue

The generated objects are ordinary Kubernetes objects; list them with the label selector:

```sh
kubectl get envoyextensionpolicies,clienttrafficpolicies,backendtrafficpolicies -A -l app.kubernetes.io/managed-by=fastwaf
```

## Mapping requests to policies

| Gateway | Information the data plane uses |
|---|---|
| Envoy Gateway | the route name (`httproute/<ns>/<name>/rule/<i>/...`) |
| kgateway | route metadata, which names the generated `TrafficPolicy` |
| Istio | a binding name set by the `EnvoyFilter` in the gRPC call |
| Traefik, ExternalAuth | the path of the forward-auth call (`/v1/check/<namespace>/<name>`) |

Client headers are never consulted.
