# Fail open and fail closed

What happens when FastWAF cannot decide: the data plane is down or slow, a request exhausts its budget, or
the gateway cannot reach the data plane at all.

## Policy failure mode

`failureMode` is `FailClosed` (default) or `FailOpen`.

| Situation | `FailClosed` | `FailOpen` |
|---|---|---|
| Request exceeds its CPU budget or the wall-clock ceiling (`budget_exceeded`) | 503 | allowed |
| No evaluation slot in time: queue full or wait timed out (`overloaded`) | 503 | allowed |
| Internal error or panic while inspecting (`internal_error`) | 503 | allowed |
| No snapshot loaded yet (`no_snapshot`), with `snapshot.noSnapshotAction: gateway` (default) | gateway answers with an error, as when it cannot reach the data plane | request passes without inspection (not on Traefik, see below) |
| No snapshot loaded yet (`no_snapshot`), with `snapshot.noSnapshotAction: failClosed` or `allow` | 503 or allowed, on every route | the same |
| Gateway cannot reach the data plane, or the message times out | gateway answers with an error (the generated glue sets the gateway's own fail mode) | request passes without inspection |

## Before the first snapshot

A data-plane pod that has just started has no snapshot yet, so it does not know which policy a route has and cannot
apply the policy's failure mode itself. Such a pod is not Ready and normally gets no traffic (see health checks
below), but a restart in a small data plane can still send it requests for a second or two. The data-plane setting
`snapshot.noSnapshotAction` decides what happens to them:

| `noSnapshotAction` | ext_proc (Envoy Gateway, kgateway, Istio) and ext_authz | forward-auth (Traefik, `ExternalAuth`) |
|---|---|---|
| `gateway` (default) | FastWAF gives no verdict: the call fails with gRPC `UNAVAILABLE`, so the gateway applies the fail mode it has for the route, exactly as when the data plane is unreachable. `FailOpen` routes pass uninspected; `FailClosed` routes get the gateway's error | 503 problem with a request id. Traefik returns it to the client (Traefik has no fail-open); a gateway built on Envoy treats a 5xx from the authorization service as an error and applies its own fail mode |
| `failClosed` | 503 problem on every route | 503 problem on every route |
| `allow` | every route passes uninspected | every route passes uninspected |

With `gateway`, what the client sees on a `FailClosed` route is the gateway's own error response, not FastWAF's
problem page:

| Gateway filter | `FailClosed` route | `FailOpen` route |
|---|---|---|
| ext_proc (`failure_mode_allow: false` / `true`) | Envoy answers 500; the access log's response details are `ext_proc_error_gRPC_error_14{fastwaf_no_snapshot;request_id=<id>}` | passes |
| gRPC ext_authz (`failure_mode_allow`) | Envoy answers `status_on_error`, 403 unless you set it; details `ext_authz_error` | passes |
| HTTP ext_authz (`ExternalAuth` on an Envoy-based gateway) | the same as gRPC ext_authz | passes |
| Traefik ForwardAuth | FastWAF's 503 problem | FastWAF's 503 problem |

The gateway applies the fail mode written in its configuration. The generated glue writes it from the policy's
`failureMode`; where a gateway cannot express one fail mode per route rule, the glue writes the strictest union
(`FailClosed` if any rule of the target is closed), so such a route fails closed. A gateway object you wrote
yourself (an ext_authz filter, a kgateway `GatewayExtension`) follows its own setting, and kgateway's default is
open.

No request passes silently. The data plane still counts and audits each one under its request id (the gateway's
`x-request-id` when it sends one, as Envoy does by default): reason `no_snapshot`, `fastwaf_internal_errors_total{kind="no_snapshot"}`,
`fastwaf_failure_mode_applied_total{failure_mode="gateway", reason="no_snapshot"}`, and an audit event with the note
`failureMode.gateway`. FastWAF cannot know whether the gateway then let the request through, so for ext_proc and
ext_authz the event's action is `log` without a status; the outcome is in the gateway's access log (by the same
request id) and its counters (Envoy: `ext_proc.<prefix>.failure_mode_allowed` and `streams_failed`, ext_authz
`failure_mode_allowed` and `error`). On forward-auth the event records the 503 that FastWAF answered.

`gateway` is the default because it is the only setting that keeps each route's own failure mode while a pod starts:
`failClosed` stops `FailOpen` routes, `allow` opens `FailClosed` routes. Set `failClosed` if every request must be
refused before the first snapshot whatever the gateway's fail mode says, for example when gateway objects you wrote
yourself fail open.

Panics are caught per request; one bad request cannot take the data plane down. Each applied failure mode is
counted in `fastwaf_failure_mode_applied_total` and `fastwaf_internal_errors_total`; shed requests (`overloaded`) also
in `fastwaf_shed_total` and `fastwaf_eval_rejected_total`.

The CPU budget (`timeouts.requestCpuBudget`, with [more for a large body](pipeline.md#budgets)) charges each request
only the CPU time its own evaluation used, so concurrency alone does not cause `budget_exceeded`. Under overload,
requests queue for an evaluation slot instead; `overloaded` means the data plane needs more CPU or more replicas.
Watch `fastwaf_eval_queued` and `fastwaf_eval_queue_wait_seconds`.

The per-message deadline (75 % of `timeouts.messageTimeout`) is wall time, so it also covers the wait for a slot and
any time the evaluation waits for CPU under the pod's CPU limit. Every evaluation looks at it: request and response
heads, bodies, trailers and messages, on every gateway. On Traefik and `ExternalAuth` it starts when the body has
arrived. An evaluation that reaches the deadline ends, and the request is decided and audited before the gateway stops
waiting:

- `overloaded`, when it used less than `timeouts.requestCpuBudget` of CPU time: it was delayed, not expensive. Counted in
  `fastwaf_shed_total` and `fastwaf_eval_rejected_total{cause="deadline"}`.
- `budget_exceeded`, when it used that much, for example a large body with [more budget](pipeline.md#budgets) than the
  deadline has room for, or when the deadline is shorter than the CPU budget.

When the gateway drops the request, the evaluation is told to end. It keeps its slot until it has ended, normally within
milliseconds, so late evaluations never use more CPU or memory than the slots allow.

!!! warning "Choose deliberately"
    `FailOpen` means that an outage or overload of the WAF leaves the service unprotected. Use it only for
    routes where availability matters more than protection, and alert on `fastwaf_failure_mode_applied_total`.

## The gateway side is always written explicitly

Gateways have their own defaults, and they differ. Measured behaviour: Envoy Gateway fails closed by default,
while kgateway generates `failure_mode_allow: true` when the field is omitted. The generated glue always writes
the fail mode explicitly (`failOpen: false` unless the effective policy says otherwise). The controller also checks
kgateway `GatewayExtension`s it did not write: one that sends traffic to the FastWAF data plane fail-open (with
`failOpen: true` in front of `FailClosed` policies, or without the field, which kgateway reads as `true`) is reported
with the condition `fastwaf.franshub.io/GatewayFailMode=False` (reason `GatewayFailOpen`) on the affected policies,
a `Warning` Event and the metric `fastwaf_controller_fail_open_extensions`. See
[kgateway: your own GatewayExtensions](../gateways/kgateway.md#your-own-gatewayextensions).

Traefik forward-auth cannot express fail-open: when the data plane is unreachable Traefik answers 500, and it returns
the 503 of a data-plane pod without a snapshot to the client. Only budget, overload and internal failures in a pod
that has its snapshot can fail open there. The controller reports this as a warning.

## Health checks

The glue configures active health checks on the data plane's `/readyz` (port 9090) and passive outlier detection
where the gateway supports them (Envoy Gateway: both; kgateway and Istio: passive only; Traefik: relies on
Service endpoints and readiness). A pod being drained or without a snapshot is not Ready and gets no traffic.

Two exceptions come from Envoy's panic routing (on by default: when fewer than half of the data-plane hosts are
healthy, Envoy balances across all of them):

- A restart in a small data plane (one replica, or one of two while its replacement starts) can leave too few healthy
  hosts for a second or two. Requests that reach the new pod before its first snapshot get `no_snapshot`: with the
  default `noSnapshotAction: gateway` the gateway applies each route's fail mode, so `FailOpen` routes stay
  available and `FailClosed` routes get the gateway's error (see above). Run at least two replicas, with a
  PodDisruptionBudget, where `FailClosed` routes must not see these errors.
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
