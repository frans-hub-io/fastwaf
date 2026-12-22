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

## Keeping a controller running

The chart runs two controller replicas with leader election (Lease `fastwaf-gateway-controller` in the release
namespace) and a PodDisruptionBudget with `minAvailable: 1`. A new leader takes over within about 15 seconds, starts a
new epoch and pushes snapshots to every proxy; proxies that already have the same objects only confirm them.

Avoid draining both controller replicas and a proxy pod at the same time: the restarted proxy pod stays not Ready
until a controller is back. Spread the controller replicas over nodes with `gateway.controller.affinity`.

## After an outage

When a controller becomes leader again, it re-reads every object, recomputes every Gateway and pushes the result.
Status catches up within a few seconds, and expired overrides are removed in the same pass. A Gateway whose
certificates or client CAs the new leader cannot read keeps its proxies and their snapshot unchanged until it can, see
[Certificates](certificates.md#when-a-certificate-or-client-ca-is-missing-or-cannot-be-read).
