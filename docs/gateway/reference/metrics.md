# Metrics and alerts

The gateway controller and every proxy pod serve Prometheus metrics on port 9090 at `/metrics`, with `/healthz` and
`/readyz`. Label values come from listener names, Gateway names and fixed sets; client addresses, client ids and
topics are never labels.

## Scraping

The chart does not scrape the gateway. With the Prometheus Operator, one `PodMonitor` covers the controller and the
proxies:

```yaml
apiVersion: monitoring.coreos.com/v1
kind: PodMonitor
metadata:
  name: fastwaf-gateway
  namespace: fastwaf-system
spec:
  selector:
    matchExpressions:
      - key: app.kubernetes.io/name
        operator: In
        values: [fastwaf, fastwaf-gateway-proxy]
  podMetricsEndpoints:
    - targetPort: 9090
      path: /metrics
      interval: 30s
```

The proxies' NetworkPolicy admits scrapes from `gateway.networkPolicy.monitoringSelectors`; the controller's from
`networkPolicy.metricsFrom`. The selector above also matches the HTTP WAF pods, which serve the same port.

## Proxy

| Metric | Type | Labels |
|---|---|---|
| `fastwaf_gw_connections_total` | counter | listener, result (`accepted`, `denied`, `limited`, `listener_full`, `source_full`, `admission`, `no_route`, `no_backend`, `backend_invalid`, `upstream_unavailable`) |
| `fastwaf_gw_connections_open` | gauge | listener |
| `fastwaf_gw_sessions_closed_total` | counter | listener, reason (`client`, `upstream`, `idle`, `stalled`, `budget`, `drain`, `evicted`, `error`, `no_route`, `no_backend`, `backend_invalid`, `upstream_unavailable`, `tls`, `sni`, `client_san`, `protocol`, `timeout`, `server`, `denied`, `denied_no_nack`, `revoked`) |
| `fastwaf_gw_admission_refused_total` | counter | listener; connections refused because the pod memory budget was spent |
| `fastwaf_gw_tls_handshakes_total` | counter | listener, result |
| `fastwaf_gw_bytes_total` | counter | listener, direction |
| `fastwaf_gw_udp_sessions` | gauge | listener |
| `fastwaf_gw_udp_datagrams_total` | counter | listener, direction, result (`ok`, `oversize`, `amplification`, and the refusal results above) |
| `fastwaf_gw_budget_bytes` | gauge | kind (`limit`, `reserved`) |
| `fastwaf_gw_buffered_bytes` | gauge | bytes in flight over all connections |
| `fastwaf_gw_conn_buffered_bytes_max`, `fastwaf_gw_conn_buffered_bytes_peak` | gauge | the largest buffer accounting of one connection, now and since start |
| `fastwaf_gw_snapshot_apply_total` | counter | result |
| `fastwaf_gw_snapshot_age_seconds` | gauge | seconds since a controller last confirmed the current snapshot; -1 before the first apply |
| `fastwaf_gw_snapshot_generation` | gauge | successful snapshot swaps |
| `fastwaf_gw_listener_bound` | gauge | listener, protocol; 1 when bound |
| `fastwaf_gw_override_active` | gauge | listener, mode; 1 while the listener runs under an override |
| `fastwaf_gw_cert_not_after_seconds` | gauge | listener; the earliest certificate expiry of a Terminate listener |
| `fastwaf_gw_drain_pending` | gauge | sessions scheduled for a staged drain and not closed yet |
| `fastwaf_gw_ready` | gauge | 1 when Ready |
| `fastwaf_gw_process_resident_memory_bytes`, `fastwaf_gw_process_anon_rss_bytes` | gauge | resident memory, and resident memory without file-backed pages |
| `fastwaf_gw_audit_events_total` | counter | kind |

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
| `l4_refused` | a connection was refused by a CIDR list, cap or rate |
| `override_connection` | a connection was accepted on a listener under an override |
| `override_expired` | an override reached its `expiresAt` on the proxy's clock; the listener enforces again; with `mode` and `reason` (`overrideUntil <unix seconds>`) |
| `drain_close` | a session was closed by a staged drain |
| `client_cert_recheck` | an open connection was closed because its client certificate no longer verifies after a client CA change |

Events never carry payloads, key material or certificate bytes.

## Alerts

With `metrics.prometheusRule.enabled`, the chart installs a `PrometheusRule` named `fastwaf-gateway`:

| Alert | Severity | Fires when | Setting |
|---|---|---|---|
| `FastWafGatewaySnapshotStale` | warning | a proxy has had no controller confirmation of its snapshot for longer than the threshold. Open sessions are not affected; changes wait for a controller | `gateway.alerts.snapshotStaleSeconds` (600) |
| `FastWafGatewayCertificateExpiring` | warning | a listener certificate expires within the threshold, for 10 minutes. Expired certificates keep being served | `gateway.alerts.certExpiringDays` (14) |
| `FastWafGatewayListenerOverride` | info | a listener has been under a `FastWafListenerOverride` for the duration | `gateway.alerts.overrideActiveFor` (1h) |

Useful queries:

```promql
sum by (listener, reason) (rate(fastwaf_gw_sessions_closed_total[5m]))
sum by (listener, result) (rate(fastwaf_gw_connections_total{result!="accepted"}[5m]))
max by (pod) (fastwaf_gw_budget_bytes{kind="reserved"}) / max by (pod) (fastwaf_gw_budget_bytes{kind="limit"})
```
