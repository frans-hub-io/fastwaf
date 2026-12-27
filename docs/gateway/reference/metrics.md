# Metrics and alerts

The gateway controller serves Prometheus metrics on port 9091 and every proxy pod on port 9090, at `/metrics`, with `/healthz` and
`/readyz`. Label values come from listener names, Gateway names and fixed sets; client addresses, client ids and
topics are never labels.

## Scraping

With `metrics.serviceMonitor.enabled` the chart scrapes the controller: the WAF controller on 9090 and the gateway
controller on 9091. It does not scrape the proxies. With the Prometheus Operator, one `PodMonitor` covers them:

```yaml
apiVersion: monitoring.coreos.com/v1
kind: PodMonitor
metadata:
  name: fastwaf-gateway-proxy
  namespace: fastwaf-system
spec:
  selector:
    matchLabels:
      app.kubernetes.io/name: fastwaf-gateway-proxy
  podMetricsEndpoints:
    - targetPort: 9090
      path: /metrics
      interval: 30s
```

The proxies' NetworkPolicy admits scrapes from `gateway.networkPolicy.monitoringSelectors`; the controller's from
`networkPolicy.metricsFrom`.

## Proxy

| Metric | Type | Labels |
|---|---|---|
| `fastwaf_gw_connections_total` | counter | listener, result (`accepted`, `denied`, `limited`, `listener_full`, `source_full`, `admission`, `no_route`, `no_backend`, `backend_invalid`, `upstream_unavailable`, `upstream_tls`) |
| `fastwaf_gw_connections_open` | gauge | listener; [finished connections](../operations/limits.md#finished-connections) with unsent data included |
| `fastwaf_gw_sessions_closed_total` | counter | listener, reason (`client`, `upstream`, `idle`, `stalled`, `budget`, `drain`, `evicted`, `evicted_idle`, `memory`, `error`, `no_route`, `no_backend`, `backend_invalid`, `upstream_unavailable`, `upstream_tls`, `tls`, `sni`, `client_san`, `client_cert`, `client_cert_expired`, `protocol`, `timeout`, `server`, `denied`, `denied_no_nack`, `revoked`, `upstream_error`); see [Close reasons](#close-reasons) |
| `fastwaf_gw_admission_refused_total` | counter | listener; connections and UDP sessions refused because the pod memory budget was spent and nothing could make room |
| `fastwaf_gw_tls_handshakes_total` | counter | listener, result (`ok`, `plaintext`, `no_client_cert`, `unknown_ca`, `expired`, `bad_client_cert`, `cert_chain_too_large`, `cert_names_too_many`, `san_mismatch`, `peer_alert`, `timeout`, `limited`, `bad_hello`, `protocol`, `io`) |
| `fastwaf_gw_bytes_total` | counter | listener, direction |
| `fastwaf_gw_udp_sessions` | gauge | listener |
| `fastwaf_gw_udp_datagrams_total` | counter | listener, direction, result (`ok`, `oversize`, `amplification`, `dropped`, `error`, and the refusal results above) |
| `fastwaf_gw_udp_unconfirmed_sessions` | gauge | listener; UDP sessions that have had no two-way exchange yet |
| `fastwaf_gw_udp_reply_errors_total` | counter | listener, result (`retried`, `closed`); errors reported by a UDP session's upstream socket |
| `fastwaf_gw_budget_bytes` | gauge | kind (`limit`, `reserved`) |
| `fastwaf_gw_memory_guard_bytes` | gauge | kind (`usage`, `limit`): the container's memory use without the page cache, kernel socket buffers included, and its limit |
| `fastwaf_gw_memory_guard_state` | gauge | the [memory guard](../operations/limits.md#memory-guard): 0 normal, 1 the budget counts as spent, 2 closing connections, -1 off |
| `fastwaf_gw_buffered_bytes` | gauge | bytes in flight over all connections |
| `fastwaf_gw_conn_buffered_bytes_max`, `fastwaf_gw_conn_buffered_bytes_peak` | gauge | the largest buffer accounting of one connection, now and since start |
| `fastwaf_gw_snapshot_apply_total` | counter | result |
| `fastwaf_gw_snapshot_age_seconds` | gauge | seconds since a controller last confirmed the current snapshot; -1 before the first apply |
| `fastwaf_gw_snapshot_generation` | gauge | successful snapshot swaps |
| `fastwaf_gw_listener_bound` | gauge | listener, protocol (`HTTP3` for the UDP port of an HTTPS listener); 1 when bound |
| `fastwaf_gw_cache_responses_total` | counter | listener, result (`hit`, `miss`, `stored`, `evicted`) of the response cache |
| `fastwaf_gw_cache_bytes` | gauge | listener; memory of the response cache in use |
| `fastwaf_gw_override_active` | gauge | listener, mode; 1 while the listener runs under an override |
| `fastwaf_gw_cert_not_after_seconds` | gauge | listener; the earliest certificate expiry of a Terminate listener |
| `fastwaf_gw_drain_pending` | gauge | sessions scheduled for a staged drain and not closed yet |
| `fastwaf_gw_ready` | gauge | 1 when Ready |
| `fastwaf_gw_process_resident_memory_bytes`, `fastwaf_gw_process_anon_rss_bytes` | gauge | resident memory, and resident memory without file-backed pages |
| `fastwaf_gw_audit_events_total` | counter | kind |
| `fastwaf_gw_audit_dropped_total` | counter | audit events dropped because the audit queue was full |

## Close reasons

`fastwaf_gw_sessions_closed_total` counts every TCP, TLS and UDP session once, under the reason it ended, and when its
sockets are closed. The reasons
that need an explanation:

| Reason | Meaning |
|---|---|
| `stalled` | a write to the client or the backend made no progress for `writeStallTimeout`, or the connection had ended and its peer did not take the remaining data (see [Finished connections](../operations/limits.md#finished-connections)) |
| `evicted` | TCP or TLS: the listener, its TLS handshake slots or the memory budget were full and a connection that had not carried a byte was closed, or a source held more than its `maxSilentConnectionsPerSource` silent connections and its oldest silent one was closed (see [Limits](../operations/limits.md#silent-connections)); also a finished connection with unsent data that made room. UDP: a new session closed an unconfirmed session to make room ([`udp.maxUnconfirmedSessions` or `udp.maxSessions`](listenerpolicy.md#specudp), or the memory budget) |
| `evicted_idle` | TCP or TLS: the listener or the memory budget was full and a connection without traffic for a while was closed for a new one (see [Limits](../operations/limits.md#full-listeners)). UDP: the same for a confirmed session |
| `memory` | the [memory guard](../operations/limits.md#memory-guard) closed the connection because the container was close to its memory limit |
| `denied` | an open connection was closed because changed `allowCIDRs`, `denyCIDRs` or `sourceRules` now refuse its source; UDP sessions of such a source are removed at the next datagram or within 250 ms. Connections refused at accept count in `fastwaf_gw_connections_total{result="denied"}` instead |
| `client_cert` | the client certificate no longer verifies after a change of the client CA, or the chain of a resumed TLS session no longer does |
| `client_cert_expired` | the client certificate expired while the connection was open, or the client resumed a TLS session with a certificate that has expired since |
| `upstream_tls` | the TLS handshake with a backend that has a `BackendTLSPolicy` failed, for example because its certificate does not match the policy |
| `upstream_error` | a UDP session ended after its upstream socket kept reporting errors (connection refused, reset, host or network unreachable) without a backend reply, or reported another error. The client's next datagram opens a new session |
| `timeout` | an MQTT client did not deliver a packet it owed within its deadline. A client that connects and sends nothing closes as `timeout` at the 5-second CONNECT deadline, and the broker is never dialled for it |
| `drain` | the staged drain closed the connection. The `drain_close` audit event names the cause in `reason`: a rollout or removal, or `override_end` |

`fastwaf_gw_udp_reply_errors_total` counts the errors of a UDP session's upstream socket. `retried` is an error the
session survived (the send is tried once more; up to 16 errors without a backend reply in between). `closed` is the
error that ended the session; the session then counts once under `upstream_error`.

`fastwaf_gw_udp_datagrams_total{result="amplification"}` counts replies the proxy did not send to the client because
they would exceed the reply cap. Until the client has sent a datagram after the backend's first reply (the session is
unconfirmed), the cap is the smaller of 3 and `replyRatio` times the bytes received from that client, with no
allowance; see [`spec.udp`](listenerpolicy.md#specudp). `dropped` is a datagram the proxy could not send because the
socket was full.

## Controller

| Metric | Type | Labels |
|---|---|---|
| `fastwaf_gw_override_active` | gauge | gateway (`namespace/name`), listener, mode (`OBSERVE`, `PASSTHROUGH`); only on the leader |
| `fastwaf_gw_controller_leader` | gauge | 1 on the replica that holds the lease |
| `fastwaf_gw_controller_gateways` | gauge | Gateways of a FastWAF class the leader plans |

The controller and the proxies both export `fastwaf_gw_override_active`; the controller's series carry a `gateway`
label, so select them with `gateway!=""`.

## Audit events

Each proxy writes audit events as JSON lines to its standard output, next to its logs:

| `kind` | When |
|---|---|
| `mqtt_decision` | an MQTT operation was denied, rate limited or closed, or allowed with `audit.allows`; with `op`, `topic`, `clientId`, `reason` and `enforced` (`false` under an `Observe` override) |
| `l4_refused` | a connection or UDP session was refused at admission: TCP, TLS (after the SNI selected a listener) and UDP. `reason` is the `fastwaf_gw_connections_total` result (`denied`, `limited`, `source_full`, `listener_full`, `admission`). With `mode: close`, an open connection was closed because changed CIDR lists or source rules refuse its source (`reason: denied`). A source rule adds `rule`, `country` and `asn` |
| `l4_source_rule` | a [source rule](listenerpolicy.md#rules-on-the-country-and-network) with `action: Log` matched a new connection or UDP session; with `rule`, `country`, `asn` and `enforced: false` |
| `l4_evicted` | an idle connection or confirmed UDP session was closed to make room on a full listener or for memory (`reason: evicted_idle`), or the memory guard closed a connection (`reason: memory`); `source` is the client that was closed |
| `override_connection` | a connection was accepted on a listener under an override |
| `override_expired` | an override reached its `expiresAt` on the proxy's clock; the listener enforces again; with `mode` and `reason` (`overrideUntil <unix seconds>`) |
| `drain_close` | a session was closed by a staged drain; `reason` is the cause, for example `override_end` when a `Passthrough` override ended and the raw connections of MQTT routes are drained so that clients reconnect and are parsed |
| `client_cert_recheck` | an open connection was closed because its client certificate no longer verifies after a client CA change |
| `client_cert_expired` | an open connection was closed because its client certificate expired (`mode: close`), or a client resumed a TLS session with an expired certificate (`mode: refuse`) |

Events never carry payloads, key material or certificate bytes.

Events go through a queue of 16 384 events to a writer thread, so a slow log pipeline never slows down connections. When
the queue is full, the event is dropped and `fastwaf_gw_audit_dropped_total` counts it. Alert on a rate above zero,
and check what reads the pod's standard output.

## Alerts

With `metrics.prometheusRule.enabled`, the chart installs a `PrometheusRule` named `fastwaf-gateway`:

| Alert | Severity | Fires when | Setting |
|---|---|---|---|
| `FastWafGatewaySnapshotStale` | warning | a proxy has had no controller confirmation of its snapshot for longer than the threshold. Open sessions are not affected; changes wait for a controller | `gateway.alerts.snapshotStaleSeconds` (600) |
| `FastWafGatewayCertificateExpiring` | warning | a listener certificate expires within the threshold, for 10 minutes. Expired certificates keep being served | `gateway.alerts.certExpiringDays` (14) |
| `FastWafGatewayListenerOverride` | info | a listener has been under a `FastWafListenerOverride` for the duration | `gateway.alerts.overrideActiveFor` (1h) |
| `FastWafGatewayMemoryPressure` | warning | the [memory guard](../operations/limits.md#memory-guard) has been holding new connections or closing open ones for 5 minutes | fixed |
| `FastWafGatewayMemoryGuardOff` | info | a proxy has run without its memory guard for 15 minutes: no cgroup v2 or no memory limit | fixed |

Useful queries:

```promql
sum by (listener, reason) (rate(fastwaf_gw_sessions_closed_total[5m]))
sum by (listener, result) (rate(fastwaf_gw_connections_total{result!="accepted"}[5m]))
max by (pod) (fastwaf_gw_budget_bytes{kind="reserved"}) / max by (pod) (fastwaf_gw_budget_bytes{kind="limit"})
max by (pod) (fastwaf_gw_memory_guard_bytes{kind="usage"}) / max by (pod) (fastwaf_gw_memory_guard_bytes{kind="limit"})
```
