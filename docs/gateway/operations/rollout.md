# Rollout and drain

Proxy pods hold long-lived sessions. A rollout, a scale-down or a node drain must not drop all of them at once, or
every client reconnects in the same second and the broker sees a storm of CONNECTs. The proxy spreads the closes.

## Staged drain

When a proxy pod receives SIGTERM:

1. Readiness goes off, so endpoints stop sending it new connections.
2. Its listeners keep accepting for 5 seconds while the endpoint change propagates, then close.
3. Its open sessions are closed over a 30-second window: in each 1-second slot at most `ceil(sessions / 30)`, in an
   order shuffled per pod.
4. Each session stops reading from its client, flushes what it already queued for up to 2 seconds, and says goodbye:
   MQTT 5 clients get DISCONNECT 0x8B (Server shutting down); MQTT 3.1.1 has no such packet, so the connection is
   closed. The upstream side is closed without a DISCONNECT, so the broker publishes the client's Will as for any
   network loss. Closes that the proxy decides for a policy reason send the broker a DISCONNECT first; see
   [Closes the proxy decides and the Will](../policy-freshness.md#closes-the-proxy-decides-and-the-will).

Clients reconnect through the Service to the remaining pods. The same drain applies to the connections of a listener
or route that a change removes, and to raw connections of MQTT routes when a `Passthrough` override ends.

## Deployment settings

The controller writes these on every proxy Deployment:

| Setting | Value | Why |
|---|---|---|
| `strategy` | `maxUnavailable: 0`, `maxSurge: 1` | a new pod starts before an old one stops |
| `minReadySeconds` | accept grace + window, rounded up (35 s) | the next old pod is stopped only after the previous one has drained |
| `terminationGracePeriodSeconds` | accept grace + window + 10 + 5 (50 s) | room for the drain and the flush |
| PodDisruptionBudget | `minAvailable: 1` from 2 replicas | voluntary evictions keep one pod serving |

A rollout of a Deployment with two replicas therefore takes about two drain windows longer than the pods need to
start. Do not lower `terminationGracePeriodSeconds` in a mutating policy: a pod killed before the window ends drops
its remaining sessions at once.

## What to watch

```sh
kubectl -n fastwaf-system rollout status deployment/fwgw-<hash>
```

```promql
sum by (pod) (fastwaf_gw_drain_pending)
sum by (listener) (rate(fastwaf_gw_sessions_closed_total{reason="drain"}[1m]))
```

Each drained session also leaves a `drain_close` audit event with a millisecond timestamp, which shows the spread
per second.

## Upgrading the gateway

The controller and the proxies come from the chart's image. `helm upgrade` replaces the controller (two replicas, one
at a time) and changes the image of every proxy Deployment, which then rolls with the staged drain above. Proxies keep
serving their last snapshot while the controller restarts.
