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
snapshot age per data-plane pod, data planes by sync state, policies by state, the top rule hits, overload (shed
requests and rejected evaluations by cause), the evaluation queue (waiting, running, slots, p99 wait), the
saturation and the admission delay p95 per data-plane pod (the autoscaling signals, see
[Sizing](sizing.md#autoscaling)), and a collapsed **Find request** row (below). Shed requests are answered within the queue timeout and are counted in the
WAF time histogram, so under overload its p50 drops while the shed rate rises: read the two panels together. The JSON is `deploy/helm/fastwaf/files/dashboards/fastwaf.json`.

## Alerts

`metrics.prometheusRule.enabled` adds:

| Alert | Fires when |
|---|---|
| `FastWafNoLeader` | no controller is leader for 5 minutes |
| `FastWafDataPlaneDisconnected` | a data-plane pod has no controller stream (`metrics.prometheusRule.disconnectedFor`, default 10 minutes) |
| `FastWafSnapshotApplyFailed` | a data-plane pod failed to apply a snapshot in the last 10 minutes |
| `FastWafDataPlanesOutOfSync` | data planes are out of sync, failed or disconnected for 15 minutes |
| `FastWafInternalPanics` | a request panic was caught in the last 10 minutes |
| `FastWafShedding` | a data-plane pod has shed requests (`fastwaf_shed_total`: `overloaded` or the stream limit) without pause for `metrics.prometheusRule.sheddingFor` (default 5 minutes) |
| `FastWafGatewayFailOpen` | for 15 minutes, a gateway extension not written by FastWAF calls the data plane fail-open while a covered policy is `failClosed` or no policy covers the traffic (`fastwaf_controller_fail_open_extensions`; see the `GatewayFailMode` condition) |
| `FastWafPoliciesInvalid` | policies are invalid, conflicted, without target or without license for 15 minutes |

Without the chart's PrometheusRule, the shedding alert as a plain Prometheus rule:

```yaml
groups:
  - name: fastwaf
    rules:
      - alert: FastWafShedding
        expr: sum by (pod) (rate(fastwaf_shed_total{namespace="fastwaf-system"}[5m])) > 0
        for: 5m
        labels:
          severity: warning
        annotations:
          summary: FastWAF data plane is shedding requests
          description: >-
            {{ $labels.pod }} sheds {{ $value | humanize }} requests per second. Shed requests follow the failure
            mode: failClosed routes answer 503, failOpen routes pass uninspected. Add CPU or replicas.
```

`fastwaf_eval_rejected_total` by `cause` tells why: `queue_full` and `queue_timeout` (no evaluation slot in time),
`deadline` (the message deadline passed while the evaluation waited for CPU, typical under a tight CPU limit).
A shorter, noisier variant fires on any shed request: `sum(increase(fastwaf_shed_total[5m])) > 0` without `for`.

Add your own alerts for what is specific to you, for example a rise in
`sum(rate(fastwaf_requests_total{action="block"}[5m]))`, and for `fastwaf_failure_mode_applied_total` (any value means requests
were affected by the failure mode), `fastwaf_unmapped_requests_total` and `fastwaf_snapshot_age_seconds`.

## Logs

The audit log is JSON on stdout of each data-plane pod, see [Audit log](../reference/audit-log.md). Ship it with the
log collector you already have. Controller logs are JSON too (`logFormat`); events about policy acceptance, snapshots
and licenses use the same envelope. `RUST_LOG` changes verbosity (`extraEnv`).

## Find a request

Every response carries the request id (`x-request-id`; the block page shows it too), and the audit event of the
request has it in `requestId`, see [Request id](../concepts/request-id.md). The data plane writes an audit event for
every non-allow decision and for the sampled allows (`audit.allowSamplePermille`), so a blocked or logged request
can always be found by its id.

The audit line is the JSON envelope of the [audit log](../reference/audit-log.md): `target` is `audit` and the event
is under `fields`, so the id is `fields.requestId` once the line is parsed as JSON.

### Grafana

The dashboard's **Find request** row has a logs panel on a Loki data source. Open the row, pick the Loki data source in
**Logs (Loki)**, and paste the id into **Request ID**. **Log stream labels** is added to the stream selector after
`namespace="$namespace"`; its default `container="dataplane"` matches the chart's data-plane container with the
labels most Kubernetes log collectors set (`namespace`, `container`); change it to what yours sets, for example
`app_kubernetes_io_component="dataplane"`. Without a Loki data source the rest of the dashboard works as before and
the row stays empty.

### Loki

```logql
{namespace="fastwaf-system", container="dataplane"}
  |= "k3vq7m2h5xw4n6p7r2t5y7z3ab"
  | json
  | target="audit"
  | fields_requestId="k3vq7m2h5xw4n6p7r2t5y7z3ab"
```

The line filter (`|=`) keeps the query cheap; `| json` flattens nested keys with `_`, so `fields.requestId` becomes
`fields_requestId`. Other useful fields after `| json`: `fields_decision_action`, `fields_decision_reason`,
`fields_policy_name`, `fields_request_path`, `fields_gatewayRequestId`, `fields_traceId`. Blocks of one policy in the
last hour:

```logql
sum by (fields_decision_reason) (
  count_over_time({namespace="fastwaf-system", container="dataplane"}
    | json | target="audit" | fields_decision_action="block" | fields_policy_name="shop/orders-api" [1h]))
```

### Elasticsearch and OpenSearch

With the line parsed as JSON at the root of the document (Filebeat or Elastic Agent `decode_json_fields` with
`target: ""`, Fluent Bit `Merge_Log On` with no key, Vector `parse_json`), the fields keep their names:

```json
GET logs-*/_search
{
  "query": {
    "bool": {
      "filter": [
        {"term": {"target": "audit"}},
        {"term": {"fields.requestId": "k3vq7m2h5xw4n6p7r2t5y7z3ab"}}
      ]
    }
  },
  "sort": [{"@timestamp": "desc"}]
}
```

In Kibana or OpenSearch Dashboards (KQL): `target : "audit" and fields.requestId : "k3vq7m2h5xw4n6p7r2t5y7z3ab"`.
Map `fields.requestId` as `keyword` (with dynamic mapping use `fields.requestId.keyword` in `term` queries). When your
shipper stores the parsed line under a key (for example `json.` or `log_processed.`), prefix the field names with it.
The request id also answers "which rules fired": the same document holds `fields.findings[].rule`.

## Tracing

OTLP export of traces and logs is **not implemented in 0.1**: the binaries do not send telemetry anywhere. The audit
event carries the W3C trace id (`traceId`) when the request has a `traceparent` header, so you can correlate audit
lines with your traces. Rely on metrics and the JSON audit log, shipped by your log collector.

The chart values `otel.endpoint` and `networkPolicy.otelEgress` are reserved for a later release: `otel.endpoint` only
sets `OTEL_EXPORTER_OTLP_ENDPOINT`, which nothing reads yet, and `otelEgress` adds an egress rule to a collector that
nothing calls. Leave both empty in 0.1.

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
