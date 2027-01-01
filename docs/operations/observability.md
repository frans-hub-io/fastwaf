# Observability

## Turn monitoring on

The chart ships three optional objects, all off by default and all in the release namespace:

| Value | Object | Needs |
|---|---|---|
| `metrics.serviceMonitor.enabled` | `ServiceMonitor` `fastwaf`: scrapes `/metrics` on port 9090 of the controller and the data plane | Prometheus Operator CRDs |
| `metrics.prometheusRule.enabled` | `PrometheusRule` `fastwaf` with the [alerts](#alerts) below | Prometheus Operator CRDs |
| `metrics.dashboard.configMap` | ConfigMap `fastwaf-dashboard` with the Grafana dashboard, labelled `grafana_dashboard: "1"` | the Grafana dashboard sidecar |

A values example for a Prometheus Operator installation (here the one from kube-prometheus-stack, whose Prometheus selects
rules and monitors by the label `release: kube-prometheus-stack` and runs in the `monitoring` namespace):

```yaml
metrics:
  serviceMonitor:
    enabled: true
    interval: 30s
    labels:
      release: kube-prometheus-stack
  prometheusRule:
    enabled: true
    labels:
      release: kube-prometheus-stack
    memoryHighRatio: 0.85
  dashboard:
    configMap: true
networkPolicy:
  metricsFrom:
    - namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: monitoring}}
```

- `labels` are added to the object's labels; set them to what your Prometheus uses in `serviceMonitorSelector` and
  `ruleSelector`, otherwise it ignores the object.
- `networkPolicy.metricsFrom` must allow your Prometheus; otherwise port 9090 is closed to it (the install notes warn
  about it).
- Prometheus must be allowed to select objects in the FastWAF namespace (`serviceMonitorNamespaceSelector` and
  `ruleNamespaceSelector`).
- The memory alert needs the cAdvisor series `container_memory_working_set_bytes` (kubelet) and the kube-state-metrics
  series `kube_pod_container_resource_limits`; both come with kube-prometheus-stack. Without them it never fires.
- The dashboard's ConfigMap can carry extra `annotations` (`metrics.dashboard.annotations`), for example the Grafana
  folder annotation your sidecar reads.

Check that it works:

```sh
kubectl -n fastwaf-system get servicemonitor,prometheusrule,configmap fastwaf fastwaf-dashboard
```

then open the Prometheus targets page (both components, port `admin`) and the rules page (group `fastwaf`). Without the
Prometheus Operator, scrape port 9090 of both Services with your own configuration and use the alert expressions below
as plain Prometheus rules. The metrics are listed in [Metrics](../reference/metrics.md).

## Dashboard

`metrics.dashboard.configMap: true` ships a ConfigMap labelled `grafana_dashboard: "1"` for the Grafana sidecar.
Panels: requests by action, WAF time per request (p50, p99), blocks by reason, unmapped requests and internal errors,
snapshot age per data-plane pod, data planes by sync state, policies by state, the top rule hits, overload (shed
requests and rejected evaluations by cause), the evaluation queue (waiting, running, slots, p99 wait), the
saturation and the admission delay p95 per data-plane pod (the autoscaling signals, see
[Sizing](sizing.md#autoscaling)), and a collapsed **Find request** row (below). Shed requests are answered within the queue timeout and are counted in the
WAF time histogram, so under overload its p50 drops while the shed rate rises: read the two panels together. The JSON is `deploy/helm/fastwaf/files/dashboards/fastwaf.json`.

## Alerts

`metrics.prometheusRule.enabled` adds one group, `fastwaf`, with these alerts. Every alert has a `severity` label, a
`summary` and a `description`; the ones that need an action in the description end with a "What to do" step. The `for`
column says which value sets how long the condition must hold.

| Alert | Severity | Fires when | `for` |
|---|---|---|---|
| `FastWafNoLeader` | critical | no controller holds the leader lease (`fastwaf_controller_leader`) | 5m, fixed |
| `FastWafDataPlaneDisconnected` | warning | a data-plane pod has no controller stream (`fastwaf_controller_connected`) | `disconnectedFor`, default 10m |
| `FastWafSnapshotApplyFailed` | warning | a data-plane pod failed to apply a snapshot in the last 10 minutes (`fastwaf_snapshot_apply_total{result="error"}`) | none |
| `FastWafAddressDatabaseMissing` | warning | a pod has no [address database](../guides/geo.md#databases) although the chart mounts one (`fastwaf_geo_database_build_timestamp_seconds`); only with `geo.*` | 10m, fixed |
| `FastWafDataPlanesOutOfSync` | warning | data planes are `out_of_sync`, `apply_failed` or `disconnected` (`fastwaf_controller_dataplanes`) | 15m, fixed |
| `FastWafUnlistedPageScript` | warning | a page of [`pageScripts`](../guides/page-scripts.md) carried a script that is not on its list, or one without `integrity` that needs it, in the last 15 minutes (`fastwaf_rule_hits_total{family="page-scripts"}`) | none |
| `FastWafInternalPanics` | warning | a request panic was caught in the last 10 minutes (`fastwaf_internal_errors_total{kind="panic"}`) | none |
| `FastWafShedding` | warning | a data-plane pod sheds requests (`fastwaf_shed_total`: `overloaded` or the stream limit) | `sheddingFor`, default 5m |
| `FastWafGatewayFailOpen` | warning | a gateway extension not written by FastWAF calls the data plane fail-open while a covered policy is `FailClosed` or no policy covers the traffic (`fastwaf_controller_fail_open_extensions`; see the `GatewayFailMode` condition) | 15m, fixed |
| `FastWafRuleFeedStale` | warning | no check of the [rule feed](rule-feed.md) succeeded for three days; the installed rules stay in force | 12h, fixed |
| `FastWafPoliciesInvalid` | info | policies are `invalid`, `conflicted`, `target_not_found` or `license_required` (`fastwaf_policies`) | 15m, fixed |
| `FastWafPolicyNotProgrammed` | warning | a policy stays `Accepted=True` without `Programmed=True` (`fastwaf_policies{state="accepted"}`), so its rules are not enforced; see [Conditions and reasons](../reference/conditions.md) | `policyNotProgrammedFor`, default 15m |
| `FastWafDataPlaneMemoryHigh` | warning | the working set of a data-plane container is above `memoryHighRatio` (default 0.85) of its memory limit (`container_memory_working_set_bytes` over `kube_pod_container_resource_limits`, container `dataplane`, pods `fastwaf-dataplane-*` in the release namespace) | `memoryHighFor`, default 15m |
| `FastWafLicenseExpiring` | warning | the Enterprise license expires within `licenseExpiringDays` (default 30; `fastwaf_license_expiry_timestamp_seconds`), also after it has expired; rendered only with `edition: enterprise` | `licenseExpiringFor`, default 1h |

All the values are under `metrics.prometheusRule` (see [Helm values](../reference/helm-values.md)).

How the two state alerts read the `fastwaf_policies` gauge: `programmed` counts policies with `Accepted=True` and
`Programmed=True`; `accepted` counts those with `Accepted=True` and no `Programmed=True` (the controller is still
delivering, or `Programmed` is `False` with a reason such as `ApplyFailed` or `NoDataPlane`); the other states are the
`Accepted=False` reasons. A policy is `accepted` for a moment after every change, which is why the default `for` is
15 minutes. The metric has no per-policy label: the alert tells that some policy is stuck, and
`kubectl get fastwafpolicies -A` shows which.

The memory alert restricts the series by the release namespace and the data-plane pod name prefix, because
kube-state-metrics exposes pod labels only when you allow them. A data plane without a memory limit gives no
`kube_pod_container_resource_limits` series, so the alert stays silent; the chart sets a limit by default
(`dataplane.resources.limits.memory`).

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
`deadline` (the message deadline passed before the evaluation had its CPU time, typical under a tight CPU limit).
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

## OTLP traces and logs

Both components export traces and logs over OTLP when an OTLP endpoint is configured. Without one nothing changes: no
exporter runs, and stdout logs, metrics and the audit log stay as they are.

### Turn it on

With the chart, point `otel.endpoint` at your OpenTelemetry Collector and allow the egress:

```yaml
otel:
  endpoint: http://otel-collector.observability.svc:4317
  protocol: grpc
networkPolicy:
  otelEgress:
    - to:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: observability
      ports:
        - port: 4317
          protocol: TCP
```

The data plane has no egress otherwise, so with `networkPolicy.enabled` the export fails (and is counted, see below)
until `otelEgress` allows the collector. All chart values are in the [Helm values](../reference/helm-values.md)
(`otel.*`): `protocol`, `traces` and `logs`, `sampler` and `samplerArg`, `resourceAttributes`, a Secret with collector
headers (`otel.headers.existingSecret`) and a Secret with TLS files (`otel.tls.existingSecret`).

Without the chart, set the standard OpenTelemetry variables on the `fastwaf dataplane` and `fastwaf controller`
processes:

| Variable | Default | Meaning |
|---|---|---|
| `OTEL_EXPORTER_OTLP_ENDPOINT` | unset (export off) | collector URL, `http://` or `https://`; over `http/protobuf` the paths `/v1/traces` and `/v1/logs` are appended |
| `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT`, `OTEL_EXPORTER_OTLP_LOGS_ENDPOINT` | unset | full URL of one signal, used as given; setting only one exports only that signal |
| `OTEL_EXPORTER_OTLP_PROTOCOL` (and `_TRACES_`, `_LOGS_` variants) | `http/protobuf` | `grpc` or `http/protobuf`; the chart sets `grpc` |
| `OTEL_EXPORTER_OTLP_HEADERS` (and `_TRACES_`, `_LOGS_` variants) | unset | `name=value` pairs sent with every export, for collector credentials; never logged |
| `OTEL_EXPORTER_OTLP_TIMEOUT` (and `_TRACES_`, `_LOGS_` variants) | `10000` | time limit of one export request in milliseconds (at most 60000) |
| `OTEL_EXPORTER_OTLP_CERTIFICATE` | unset | PEM CA bundle trusted for an `https://` endpoint, in addition to the system roots |
| `OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE`, `OTEL_EXPORTER_OTLP_CLIENT_KEY` | unset | PEM client certificate and key for mutual TLS (both or neither) |
| `OTEL_SERVICE_NAME` | `fastwaf-dataplane`, `fastwaf-controller` | `service.name` |
| `OTEL_RESOURCE_ATTRIBUTES` | unset | extra resource attributes, for example `deployment.environment=prod`; `service.version` and, from the pod, `k8s.pod.name`, `k8s.namespace.name` and `k8s.pod.uid` are added |
| `OTEL_TRACES_SAMPLER`, `OTEL_TRACES_SAMPLER_ARG` | `parentbased_always_on` | `always_on`, `always_off`, `traceidratio`, `parentbased_always_on`, `parentbased_always_off`, `parentbased_traceidratio`; the argument is the ratio from 0 to 1 |
| `OTEL_TRACES_EXPORTER`, `OTEL_LOGS_EXPORTER` | `otlp` | `none` turns one signal off |
| `OTEL_SDK_DISABLED` | `false` | `true` turns export off |
| `OTEL_BSP_MAX_QUEUE_SIZE`, `OTEL_BSP_MAX_EXPORT_BATCH_SIZE`, `OTEL_BSP_SCHEDULE_DELAY` | `2048`, `512`, `5000` ms | span queue, batch size and export interval |
| `OTEL_BLRP_MAX_QUEUE_SIZE`, `OTEL_BLRP_MAX_EXPORT_BATCH_SIZE`, `OTEL_BLRP_SCHEDULE_DELAY` | `2048`, `512`, `1000` ms | the same for log records |

An invalid value stops the process at start-up with a configuration error (exit code 2), and
`fastwaf check-config --role dataplane` or `--role controller` reports it. The `http/json` protocol and OTLP
compression are not supported. TLS uses rustls; the system roots come from the image (`/etc/ssl/certs`).

### Traces

The data plane starts one span per inspected request, `fastwaf.inspect` (kind `SERVER`). When the request carries a
W3C `traceparent`, the span is its child, so it appears inside the gateway's trace; configure tracing in your gateway
to see the whole request. Attributes:

| Attribute | Value |
|---|---|
| `fastwaf.request_id` | the FastWAF request id, as in `x-request-id` and the audit event |
| `fastwaf.adapter`, `fastwaf.gateway` | `ext_proc`, `ext_authz` or `forward_auth`; the gateway kind |
| `http.request.method`, `server.address` | method and host of the inspected request |
| `http.route` | route template of the matched OpenAPI operation, when one matched |
| `fastwaf.binding`, `fastwaf.policy` | binding reference (for example `httproute/shop/orders`) and policy (`<namespace>/<name>`) |
| `fastwaf.decision.action`, `.reason`, `.enforcement`, `.score`, `.status` | the decision, as in the audit event; `status` only for a block |
| `fastwaf.decided_by` | the pipeline step that decided (`decidedBy`) |
| `fastwaf.rule_ids` | ids of the counted rules that matched, for a block (at most 16) |
| `fastwaf.body_bytes`, `fastwaf.waf_time_us` | inspected body bytes; WAF time in microseconds |
| `fastwaf.stream_end` | `completed`, `client_aborted`, `gateway_error` or `timeout` |

The span status is `ERROR` when a failure mode decided (timeouts, overload, internal errors); a block is not an error.
Spans never contain header values, cookies, query values, bodies, payload snippets or the client address; string
attributes are cut at 256 bytes and control characters replaced.

The controller exports a `fastwaf.reconcile` span per full reconcile, with children `fastwaf.reconcile.resolve`,
`.compile`, `.glue`, `.publish` and `.status`; a failed reconcile has status `ERROR`.

**Sampling.** The default `parentbased_always_on` follows the gateway: a request whose `traceparent` is not sampled
gets no exported span, and requests without a `traceparent` are all sampled. At high request rates either sample in
the gateway or set `otel.sampler: parentbased_traceidratio` with, for example, `otel.samplerArg: "0.01"`. Attributes of
an unsampled request are never built.

**A client's `traceparent`.** FastWAF takes the `traceparent` header as the gateway passes it on. When clients can
set it (the gateway neither starts a new trace nor removes the client's header), a client decides whether the span
of its request is exported: with `parentbased_always_on` a `traceparent` with the sampled flag clear means no span,
with `parentbased_traceidratio` a set flag means always a span. The client's trace id also goes into the audit event
(`traceId`) and the OTLP log record. Audit events are written for every decision either way, so blocks are never
missing from the audit log; only traces depend on it. If traces matter for security review, configure the gateway to
start its own trace for requests from outside, or to remove `traceparent` and `tracestate` at the edge.

### Logs

With log export on, every log event that passes `RUST_LOG` is also sent as an OTLP log record, and every audit event
too: event name `fastwaf.audit`, target `audit`, body the same `fields` JSON as the audit line on stdout (payload
envelopes only with `audit.payloadEnvelopes`). Audit records go to OTLP also when `audit.stdout` is off. Records emitted
for a request carry its trace and span ids: the `fastwaf.inspect` span's, or the gateway's `traceparent` when trace
export is off. The controller's log events inside a reconcile carry the reconcile span's ids. stdout logging is
unchanged.

### Delivery, drops and failures

Request handling never waits for the collector: spans and log records go into bounded queues that background threads
export in batches. When a queue is full, new items are dropped; items of an export that failed (collector unreachable,
timeout, rejected) are lost too. Both are counted:

```promql
sum by (signal, reason) (rate(fastwaf_otlp_dropped_total[5m]))
```

`reason` is `queue_full` or `export_failed`, `signal` is `traces` or `logs`; the metric exists only while OTLP export is
on. Export errors are also logged on stdout at `warn` (target `opentelemetry_sdk`). An unavailable collector does not
change readiness, and on shutdown the components flush for at most five seconds per signal.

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
