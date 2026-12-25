# Controller loss

The proxies need the controller for changes, not for traffic. With every controller replica down:

| What | Behaviour |
|---|---|
| Ready proxy pods | keep serving their last snapshot, indefinitely; open sessions are not affected |
| Backend pods restarting or scaling | absorbed: proxies dial the Service ClusterIP, and the cluster's Service proxy follows the pods |
| A backend Service deleted or recreated with a new ClusterIP | waits for the controller |
| New or changed Gateways, routes, policies, certificates, listener policies and overrides | wait for the controller |
| Override expiry | applied by every proxy on its own clock: when `expiresAt` passes the listener enforces again, without a new snapshot |
| A proxy pod that starts (rollout, eviction, crash) | binds no listener and stays not Ready until a controller pushes its first snapshot |
| Certificates that expire | keep being served |

## Signals

- `fastwaf_gw_snapshot_age_seconds` grows on every proxy; the `FastWafGatewaySnapshotStale` alert fires after
  `gateway.alerts.snapshotStaleSeconds` (10 minutes by default).
- `fastwaf_gw_controller_leader` is 0 or absent on every controller replica.
- Gateway and route status stops changing; `Programmed` keeps its last value.

## Kinds the controller needs

The controller needs `GatewayClass`, `Gateway`, `HTTPRoute`, `GRPCRoute`, `TLSRoute`, `TCPRoute`, `UDPRoute` and
`BackendTLSPolicy` (`gateway.networking.k8s.io/v1`) and `FastWafBrokerPolicy`, `FastWafListenerPolicy`,
`FastWafListenerOverride`, `FastWafRoutePolicy` and `FastWafProxyConfig` (`fastwaf.franshub.io/v1alpha1`). It
asks the API server which of them it serves, tries again after an error, and becomes Ready only when all of them are
served and listed. It repeats the question every 30 seconds, so a CustomResourceDefinition installed later is picked up
without a restart.

When one of them is missing or removed, the controller does not take that for "no objects": it stops writing status,
data-plane objects and snapshots, the proxies keep the snapshot they have, and `/readyz` and the controller log name
the kind. Proxy pods that start while the controller is not Ready get no snapshot and stay not Ready until it is. With
`gateway.crds.install: false`, install the four FastWAF gateway CustomResourceDefinitions before the chart.

`ReferenceGrant` is optional: while it is not served, references to other namespaces are refused.

```sh
kubectl -n fastwaf-system get pods -l app.kubernetes.io/component=controller
kubectl -n fastwaf-system describe pods -l app.kubernetes.io/component=controller
```

## Keeping a controller running

The chart runs one controller Deployment for the WAF controller and the gateway controller. It has two replicas with
one leader election for both (Lease `fastwaf-controller` in the release namespace) and a PodDisruptionBudget with
`minAvailable: 1`. A new leader takes over within about 15 seconds, starts a new epoch and pushes snapshots to every
proxy; proxies that already have the same objects only confirm them.

Avoid draining both controller replicas and a proxy pod at the same time: the restarted proxy pod stays not Ready
until a controller is back. Spread the controller replicas over nodes with `controller.affinity`.

## After an outage

When a controller becomes leader again, it re-reads every object, recomputes every Gateway and pushes the result.
Status catches up within a few seconds, and expired overrides are removed in the same pass. A Gateway whose
certificates or client CAs the new leader cannot read keeps its proxies and their snapshot unchanged until it can, see
[Certificates](certificates.md#when-a-certificate-or-client-ca-is-missing-or-cannot-be-read).
