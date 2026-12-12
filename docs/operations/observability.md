# Observability

## Metrics

Enable scraping with the chart:

```yaml
metrics:
  serviceMonitor: {enabled: true, interval: 30s}
  prometheusRule: {enabled: true}
  dashboard: {configMap: true}
networkPolicy:
  metricsFrom:
    - namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: monitoring}}
```

`networkPolicy.metricsFrom` must allow your Prometheus; otherwise port 9090 is closed to it. The metrics are listed in
[Metrics](../reference/metrics.md).

## Dashboard

`metrics.dashboard.configMap: true` ships a ConfigMap labelled `grafana_dashboard: "1"` for the Grafana sidecar.
Panels: requests by action, WAF time per request (p50, p99), blocks by reason, unmapped requests and internal errors,
snapshot age per data-plane pod, data planes by sync state, policies by state and the top rule hits. The JSON is
`deploy/helm/fastwaf/files/dashboards/fastwaf.json`.

## Alerts

`metrics.prometheusRule.enabled` adds:

| Alert | Fires when |
|---|---|
| `FastWafNoLeader` | no controller is leader for 5 minutes |
| `FastWafDataPlaneDisconnected` | a data-plane pod has no controller stream (`metrics.prometheusRule.disconnectedFor`, default 10 minutes) |
| `FastWafSnapshotApplyFailed` | a data-plane pod failed to apply a snapshot in the last 10 minutes |
| `FastWafDataPlanesOutOfSync` | data planes are out of sync, failed or disconnected for 15 minutes |
| `FastWafInternalPanics` | a request panic was caught in the last 10 minutes |
| `FastWafPoliciesInvalid` | policies are invalid, conflicted, without target or without license for 15 minutes |

Add your own alerts for what is specific to you, for example a rise in
`sum(rate(fastwaf_requests_total{action="block"}[5m]))`, and for `fastwaf_failure_mode_applied_total` (any value means requests
were affected by the failure mode), `fastwaf_unmapped_requests_total` and `fastwaf_snapshot_age_seconds`.

## Logs

The audit log is JSON on stdout of each data-plane pod, see [Audit log](../reference/audit-log.md). Ship it with the
log collector you already have. Controller logs are JSON too (`logFormat`); events about policy acceptance, snapshots
and licenses use the same envelope. `RUST_LOG` changes verbosity (`extraEnv`).

## Tracing

Set `otel.endpoint` to an OTLP endpoint; the chart sets `OTEL_EXPORTER_OTLP_ENDPOINT` on both components. The audit
event carries the W3C trace id when the request has one. If you use `networkPolicy.otelEgress`, the data plane gets
an egress rule to the collector; this is the only egress the data plane may have. Export of traces and logs over OTLP
is not fully implemented in 0.1; rely on metrics and the JSON audit log.

## Useful queries

```promql
# blocks per policy and reason
sum by (policy, reason) (rate(fastwaf_requests_total{action="block"}[5m]))

# would-be blocks in monitor mode
sum by (policy) (rate(fastwaf_requests_total{enforcement="monitor",action="log"}[5m]))

# WAF time p99
histogram_quantile(0.99, sum by (le) (rate(fastwaf_request_duration_seconds_bucket[5m])))

# which rules fire the most
topk(10, sum by (rule) (rate(fastwaf_rule_hits_total[1h])))
```
