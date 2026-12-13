# Fail open and fail closed

What happens when FastWAF cannot decide: the data plane is down or slow, a request exhausts its budget, or
the gateway cannot reach the data plane at all.

## Policy failure mode

`failureMode` is `failClosed` (default) or `failOpen`.

| Situation | `failClosed` | `failOpen` |
|---|---|---|
| Request exceeds its CPU budget or the wall-clock ceiling (`budget_exceeded`) | 503 | allowed |
| No evaluation slot in time: queue full or wait timed out (`overloaded`) | 503 | allowed |
| Internal error or panic while inspecting (`internal_error`) | 503 | allowed |
| No snapshot loaded yet (`no_snapshot`) | data-plane setting `snapshot.noSnapshotAction`: 503 (`failClosed`, default) | the same: 503 unless `noSnapshotAction: allow` |
| Gateway cannot reach the data plane, or the message times out | gateway answers with an error (the generated glue sets the gateway's own fail mode) | request passes without inspection |

Without a snapshot the data plane does not know which policy a route has, so `no_snapshot` cannot follow the
policy's failure mode: the data-plane setting `snapshot.noSnapshotAction` decides for every route. Such a pod is not
Ready, so normally it gets no traffic (see health checks below).

Panics are caught per request; one bad request cannot take the data plane down. Each applied failure mode is
counted in `fastwaf_failure_mode_applied_total` and `fastwaf_internal_errors_total`; shed requests (`overloaded`) also
in `fastwaf_shed_total` and `fastwaf_eval_rejected_total`.

The CPU budget (`timeouts.requestCpuBudget`) charges each request only the CPU time its own evaluation used, so
concurrency alone does not cause `budget_exceeded`. Under overload, requests queue for an evaluation slot instead;
`overloaded` means the data plane needs more CPU or more replicas. Watch `fastwaf_eval_queued` and
`fastwaf_eval_queue_wait_seconds`.

The per-message deadline (75 % of `timeouts.messageTimeout`) is wall time, so it also covers the wait for a slot and
any time the evaluation waits for CPU under the pod's CPU limit. A request whose evaluation is still running when
the deadline passes gets `overloaded` (counted in `fastwaf_shed_total` and `fastwaf_eval_rejected_total{cause="deadline"}`):
it was delayed, not expensive, since the data plane stops a request that used its CPU budget by itself. It gets
`budget_exceeded` only when the message deadline is shorter than the CPU budget.

!!! warning "Choose deliberately"
    `failOpen` means that an outage or overload of the WAF leaves the service unprotected. Use it only for
    routes where availability matters more than protection, and alert on `fastwaf_failure_mode_applied_total`.

## The gateway side is always written explicitly

Gateways have their own defaults, and they differ. Measured behaviour: Envoy Gateway fails closed by default,
while kgateway generates `failure_mode_allow: true` when the field is omitted. The generated glue always writes
the fail mode explicitly (`failOpen: false` unless the effective policy says otherwise), and the controller warns
about any kgateway `GatewayExtension` that points at the FastWAF data plane without `failOpen`.

Traefik forward-auth cannot express fail-open: when the data plane is unreachable Traefik answers 500. Only
failures inside the data plane can fail open there. The controller reports this as a warning.

## Health checks

The glue configures active health checks on the data plane's `/readyz` (port 9090) and passive outlier detection
where the gateway supports them (Envoy Gateway: both; kgateway and Istio: passive only; Traefik: relies on
Service endpoints and readiness). A pod being drained or without a snapshot is not Ready and gets no traffic.

Two exceptions come from Envoy's panic routing (on by default: when fewer than half of the data-plane hosts are
healthy, Envoy balances across all of them):

- A restart in a small data plane (one replica, or one of two while its replacement starts) can leave too few healthy
  hosts for a second or two. Requests that reach the new pod before its first snapshot get `no_snapshot` (503 by
  default) on every route, `failOpen` routes included. Run at least two replicas, with a PodDisruptionBudget, where
  that matters.
- The active health check comes from the gateway proxy pods to port 9090. If a network policy blocks it, every
  data-plane host fails its health check, Envoy stays in panic mode, and the health check protects nothing: new
  pods get traffic before they are Ready. The chart's own NetworkPolicy allows the check from
  `networkPolicy.gatewaySelectors`; any other policy on the gateway pods (egress) or the data-plane pods must allow
  it too.

## Unmapped requests

A request that maps to no policy (for example a new route before the controller has reconciled) runs the
baseline policy. Set `unmapped.action` in the controller configuration to `failClosed` (503) or `allow` if you
prefer a different behaviour.

## Controller outage

The controller is not on the request path. If it is down, the data plane keeps serving its last snapshot; new
policy changes wait until a controller is leader again.
