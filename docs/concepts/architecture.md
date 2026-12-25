# Architecture

```mermaid
flowchart LR
    subgraph cluster[Cluster]
      GW[Gateway proxies]
      subgraph fw[fastwaf-system]
        CTRL[Controller<br/>leader elected]
        DP1[Data plane pod]
        DP2[Data plane pod]
      end
      API[(Kubernetes API)]
    end
    GW -- "ext_proc / ext_authz :9002<br/>forward-auth :8081" --> DP1
    GW --> DP2
    CTRL -- "snapshots, mTLS :9444" --> DP1
    CTRL --> DP2
    CTRL <-- "watch policies, specs, rule sets, routes<br/>write gateway glue, status" --> API
```

## The gateway calls FastWAF

FastWAF does not proxy traffic. The gateway sends each request to the data plane and acts on the answer:

| Gateway | Call | Port |
|---|---|---|
| Envoy Gateway, kgateway, Istio | Envoy `ext_proc` (gRPC); `ext_authz` is also served | 9002 |
| Traefik, Gateway API `ExternalAuth` (HTTP) | forward-auth over HTTP | 8081 |

The data plane answers with allow, or with an immediate response (a 4xx block). For `ext_proc` the gateway
sends the request headers, then the body according to the processing mode that the generated configuration sets.

## Controller and data plane

Both are the same binary and image, started with a different subcommand, and run as two Deployments.

| | Controller | Data plane |
|---|---|---|
| Replicas | 2 by default, one leader | 2 by default, all serve |
| Talks to Kubernetes API | yes | no (no service account token) |
| Egress | API server, DNS, data-plane pods | none |
| Job | watches `FastWafPolicy`, `FastWafApiSpec`, `FastWafRuleSet`, `FastWafInstallation`, Gateways and routes; resolves OpenAPI sources; merges and compiles policies; writes gateway glue and status; pushes snapshots; evaluates the Enterprise license | inspects requests; applies snapshots atomically; serves metrics and health |

Only the leader writes to the API and pushes snapshots; followers keep their caches warm and serve health only.

## Snapshots

A snapshot is the compiled form of all effective policies: a binding table (which route maps to which policy),
the policies, the rule sets and the API models. Snapshots are content-addressed: the controller sends only
the objects a data-plane pod does not already have, so changing one exclusion does not resend a large specification.

- Delivery is a gRPC stream from the leader to every data-plane pod on port 9444, authenticated with mutual TLS.
  The data plane accepts only a client certificate carrying the controller's service DNS name.
- The data plane compiles the new snapshot off the request path and swaps it in atomically. A request uses the
  snapshot that was current when it started and keeps it until it ends.
- A snapshot that fails to apply is rejected and the last good one keeps serving; the controller reports
  `Programmed=False` with reason `ApplyFailed`.
- The controller stores the last good policies, with the documents they were built from, in its namespace before it
  publishes them. After a restart it reads them first, so a policy whose specification or rule set has disappeared
  keeps protecting as before.
- With the controller unreachable the data plane keeps serving its last snapshot indefinitely. The metric
  `fastwaf_snapshot_age_seconds` grows and a chart alert fires.
- A data-plane pod is Ready only after its first successful apply. Before the first snapshot, requests get the
  `noSnapshotAction`; the default `gateway` leaves them to the gateway's fail mode for each route, see
  [failure modes](failure-modes.md#before-the-first-snapshot).

## No egress for the data plane

The data plane never fetches specifications or rules, and it never contacts the Kubernetes API. All it needs is
pushed to it. The chart NetworkPolicy denies its egress; the only optional exception is the egress rule for a telemetry
collector (`networkPolicy.otelEgress`) when OTLP export is on, see [Observability](../operations/observability.md#otlp-traces-and-logs).
Specifications, rule files and license material are untrusted input and are
validated by the controller with size, depth and node limits before they reach a snapshot.

Readers connect to the data plane, never the other way round: the controller pushes snapshots to the internal
listener, and in Enterprise the console's collector pulls decisions from the same listener under its own identity
(see [internal listener identities](../operations/security.md#internal-listener-identities)). Protection never
depends on a reader being connected.

## Mapping a request to a policy

The data plane never trusts client-controlled values to choose a policy. It uses information the gateway
provides: the route name (Envoy Gateway), the Gateway's binding with the route name and metadata (Istio), the route
metadata (kgateway) or the forward-auth path (Traefik, `ExternalAuth`). A request that maps to no policy runs the **baseline policy** (signatures at paranoia
level 1, default limits, fail closed) and is counted in `fastwaf_unmapped_requests_total`. The controller option
`unmapped.action` can change that to `failClosed` or `allow`.

Gateways without any `FastWafPolicy`, and routes of a Gateway without a policy at any level, get no glue and are not
inspected.
