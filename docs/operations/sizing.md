# Sizing and limits

## Defaults

| | Controller | Data plane |
|---|---|---|
| Replicas | 2 (one leader) | 2 (all serve); a PodDisruptionBudget `minAvailable: 1` from 2 replicas |
| Requests | 100m CPU, 256Mi | 500m CPU, 512Mi |
| Limits | 1 CPU, 1Gi | 2 CPU, 1Gi |
| Autoscaling | | on: HorizontalPodAutoscaler on CPU 70 %, 2 to 10 replicas (`dataplane.autoscaling`); the latency modes below are recommended |

The data plane is updated with `maxUnavailable: 0`, so capacity is kept during upgrades. The controller is stopped before
the new version starts, so two versions never work on the same objects; the data plane keeps its configuration meanwhile.

## Data-plane memory

Keep the memory limit above `snapshot.objectCacheBytes` (512 MiB by default) plus the compiled policies and the
in-flight requests described below. A rule set and large OpenAPI documents are compiled in memory; compiled policies
are shared by digest between policies that use the same specification or rule set. If you import very large
specifications (several megabytes of JSON), raise the memory limit and watch `fastwaf_snapshot_bytes`.

### Measured figures

The figures are bytes of heap that the engine allocated, counted by a counting allocator around mimalloc (the shipped
allocator) on a release build on one development machine (measured with 0.1.0; rerun the command below for the
version you run). Resident memory is higher by the allocator's
overhead; plan 20 to 30 % on top. Reproduce them with:

```sh
cargo run --release -p fastwaf-memcheck
```

**Compiled policies.**

| Item | Memory |
|---|---|
| Embedded CRS 4.31.0 rule set (237 rules), compiled once per process and shared by every policy that uses it | 20.4 MiB |
| Base rules only, compiled once | 0.3 MiB |
| Each further policy over a rule set that is already compiled, without OpenAPI | about 2.5 KiB |
| OpenAPI document of 3.5 KB (Petstore, 3 operations): imported model, shared by digest | 18 KiB |
| OpenAPI document of about 190 KB (200 operations with bodies): imported model, shared by digest | 1.5 MiB |
| Each further policy over an imported model | 3 to 6 KiB |

So a policy costs its rule set once and its OpenAPI model once, whatever the number of policies that use them. A
document of N bytes costs roughly 5 to 8 times N bytes as a model. 100 policies over the CRS and one 190 KB document
measured about 22 MiB in total.

**No copy of the policy per worker.** The data plane holds the compiled policies in one snapshot,
`fastwaf_snapshot::Snapshot`, which maps the policy digest to `Arc<CompiledPolicy>`; the current snapshot sits in an
`ArcSwap` (`fastwaf_snapshot::Store`). A request takes a reference with a lock-free load, and
`fastwaf_engine::Transaction::new` takes an `Arc<CompiledPolicy>`. The compiled rule set (`Arc<CompiledRuleSet>`) and
the compiled OpenAPI model (`Arc<CompiledApi>`) are shared inside it. Adding workers or CPUs does not add policy
memory. During a snapshot update the previous snapshot stays in memory until the requests that hold it finish.

**Regex search caches.** Besides the compiled policies, each regular expression keeps search caches that grow with the
inputs it has seen, up to 2 MiB per expression and 16 MiB per expression set, one per thread that evaluates it. Request
bodies of 64 KiB or more are evaluated on separate blocking threads, which hold their own caches. This memory grows with
the number of distinct requests a pod has seen, not with the request count, and levels off; it is not returned to the
system when traffic stops, so resident memory shows the peak.

**Measured under load.** A 3-hour soak of one data-plane pod (1 CPU, CRS 4.31.0 at PL1, 3.7 million requests at about
300 requests per second: real-world legitimate traffic, attacks and bodies up to 1 MB) settled at about 300 MiB resident
(337 MiB working set) after the first hour and grew by at most 4 MiB per hour after that. Replaying the same traffic adds
almost nothing. A pod with a 384 MiB limit was killed for memory under such traffic, so give the data plane at least
512 MiB, and more with large OpenAPI documents, many policies with their own rule sets or large `rateLimits.maxKeys`.

**In-flight requests.** A request holds a `Transaction` while the gateway streams its headers and body. Measured with
the CRS at paranoia 1, a client at 198.51.100.7, a browser-like header set (about 600 bytes of headers):

| Request | Peak heap during evaluation | Retained after the verdict |
|---|---|---|
| GET, headers only | 7 KiB | 6.5 KiB |
| JSON, 4 KiB | 130 KiB | 100 KiB |
| JSON, 64 KiB | 1.8 MiB (28 times the body) | 1.3 MiB |
| JSON, 256 KiB | 3.8 MiB (14 times) | 1.9 MiB |
| JSON, 1 MB | 11.5 MiB (11.5 times) | 4.4 MiB |
| urlencoded form, 4 KiB | 98 KiB | 78 KiB |
| urlencoded form, 64 KiB | 160 KiB (2.5 times) | 5.5 KiB |
| urlencoded form, 256 KiB | 350 KiB (1.4 times) | 5.5 KiB |
| urlencoded form, 1 MB | 1.1 MB (1.1 times) | 5.5 KiB |

`size_of::<Transaction>()` is 2696 bytes; the rest of the fixed state is the request's headers and its findings.

Use this formula per stream that is in flight:

```text
memory per request  =  about 7 KiB fixed
                     + the request headers (their size, up to limits.maxTotalHeaderBytes)
                     + the buffered body, up to bodyLimits.maxBodyBytes
                     + parse state, about 1.1 times the body for forms and up to 30 times
                       the body for JSON with many short fields (the figures above)
```

Bodies dominate. The gateway buffers the body as well, up to `maxBodyBytes` plus 1 MiB per connection, in its own
memory; that is the gateway's, not FastWAF's. Only `evaluation.maxConcurrent` evaluations (the CPUs of the pod) run
at a time, so the parse state is paid by that many requests at once, while the other streams hold what they have
buffered so far. For a pod limit, the worst case is `maxStreams` streams each holding a full body, which the default
limits do not make likely; size it from your traffic instead: concurrent requests with a body (requests per second
times the latency of the slowest uploads) times the typical body size, plus one parse state per CPU of the pod.
Lowering `bodyLimits.maxBodyBytes` is the effective way to bound it.

## CPU and cost

Cost depends on the share of requests with a body, the size of bodies, the paranoia level and the number of free-text
fields. Measure with your own traffic. Relative figures from a development-machine benchmark (not a guarantee):

- `ext_proc` on Envoy Gateway, kgateway and Istio costs a fraction of a millisecond of added latency for a GET
  request and about 0.6 ms more for a 64 KiB body; saturated throughput with the WAF on two cores was about half of
  the throughput without it.
- Traefik forward-auth costs roughly three times as much per request.
- Body signatures dominate the cost on large bodies; higher paranoia levels add rules to run.

### Inspection cost by request shape

The table gives the engine's CPU time per request (parsing, validation, rules and verdict; gateway and gRPC not
included) relative to a headers-only GET inspected with the embedded CRS at paranoia 1. The inputs are synthetic:
JSON documents with many short strings and a few long free-text fields, an urlencoded form of about 60 KB with one
long field, and a multipart body with eight text parts. Use it for relative sizing only.

| Request | Signatures off | Base rules PL1 | CRS PL1 | CRS PL2 | CRS PL4 |
|---|---|---|---|---|---|
| GET, headers only | 0.1 | 0.3 | 1 | 1.2 | 1.4 |
| JSON 4 KiB | 1 | 3 | 9 | 12 | 13 |
| JSON 64 KiB | 19 | 59 | 130 | 155 | 160 |
| JSON 1 MiB | 310 | 720 | 1700 | 2050 | 2150 |
| Form, 60 KB | 12 | 33 | 145 | 200 | 205 |
| Multipart, 8 text parts (17 KB) | 1.2 | 6 | 40 | 53 | 58 |

- Cost grows about linearly with the number and size of inspected fields. Rules dominate: with the CRS, parsing and
  validation are a sixth or less of the total.
- Each step from paranoia 1 to 2 adds a fifth to a third; paranoia 4 costs about 1.3 to 1.4 times paranoia 1.
- Values that repeat within a request (JSON member names of an array of objects, enumerations, tags) are inspected
  once while no rule has matched; such bodies cost less than bodies of the same size with distinct values.
- Long text without spaces, such as a file in base64 inside JSON or a form, costs the most: about 100 to 160 ms for 1 MiB
  with the CRS on a fast core, and two to three times that on a slow one. The CPU budget grows with the body
  ([budgets](../concepts/pipeline.md#budgets)), but an evaluation also ends at the message deadline, 150 ms by default. A
  body that compresses very well has less time than the same body sent without compression. If you accept such bodies,
  raise `timeouts.messageTimeout` and, on slow cores, `timeouts.requestCpuBudget`, send files as parts of a multipart
  form, lower `bodyLimits.maxBodyBytes`, or skip signatures on operations whose bodies are validated by an OpenAPI schema.

To measure on your own hardware, run the ignored latency harness, which prints p50, p99 and throughput per input
class and rule set:

```sh
cargo test --release -p fastwaf-engine --test latency -- --ignored --nocapture
```

`FASTWAF_LATENCY_FILTER` selects rows (for example `crs-pl2` or `json-64k`). Building with `--features profile`
adds a per-section breakdown (transform chains, automaton scans, single rules, detectors).

Scale data-plane replicas horizontally; they share nothing. The per-request CPU budget (`timeouts.requestCpuBudget`, default
50 ms, and 10 ms more for each 64 KiB of body, up to the message deadline) bounds the worst case for any single request. It
counts CPU time, so it does not depend on load.

Each pod evaluates at most one request per CPU of its limit at a time (`dataplane.config.evaluation.maxConcurrent`,
detected from the cgroup CPU quota) and queues the rest for up to `queueTimeoutMillis` (100 ms). Queueing keeps the
latency of each request close to its own CPU time; a growing `fastwaf_eval_queue_wait_seconds` or any
`fastwaf_eval_rejected_total` means the pods need more CPU or replicas. Give the data plane whole CPUs as limits
(for example `1` or `2`); a fractional limit is rounded up to the next slot. On a pod with one CPU there is one
runtime worker and one slot, so an evaluation rarely waits for a slot: overload shows as requests waiting before the
data plane runs them, which `fastwaf_admission_delay_seconds` measures (see [Autoscaling](#autoscaling)).

## Autoscaling

The chart installs a HorizontalPodAutoscaler for the data plane by default (`dataplane.autoscaling.mode: cpu`, 2 to
10 replicas, CPU 70 %). It needs nothing but metrics-server. CPU is a weak signal for this workload, though:

- Utilization is measured against the CPU **request** (500m by default) while the pod may use its whole limit (2
  CPUs). 70 % of the request is 0.35 CPU: the default scales out early, and the number does not tell how close a pod
  is to saturation.
- A saturated pod's CPU usage stops at its quota. From then on requests wait and latency grows while CPU stays flat.
- With one CPU per pod, overload never reaches the evaluation queue (see above), so `fastwaf_eval_*` and
  `fastwaf_shed_total` stay quiet until requests are already late.

The data plane therefore exports two saturation signals, and the modes `keda` and `prometheusAdapter` scale on them:

| Signal | PromQL (per pod) | Meaning |
|---|---|---|
| Saturation ratio | `sum by (pod) (rate(fastwaf_busy_seconds_total[1m])) / sum by (pod) (fastwaf_cpus)` | share of the pod's CPUs that the data plane keeps busy: runtime workers running tasks plus large-body evaluations on the blocking pool, in wall time. It grows in proportion to load and passes 1 when threads wait for CPU under the quota |
| Admission delay | `histogram_quantile(0.95, sum by (pod, le) (rate(fastwaf_admission_delay_seconds_bucket[1m])))` | how long a request arriving now waits before its evaluation starts: for a runtime worker, then for an evaluation slot. A probe samples it every 100 ms on the same scheduler path as a request whose bytes just arrived, so it works the same on one-CPU and many-CPU pods |

**Recommended signal: the saturation ratio with target 0.7, boosted while the admission delay p95 is above 10 ms**
(the default of both latency modes). The autoscaler sees one number per deployment:

```text
sum(rate(fastwaf_busy_seconds_total[1m])) / avg(fastwaf_cpus)
  × clamp(p95(fastwaf_admission_delay_seconds) / 0.01, 1, 2)
```

- The saturation ratio sizes the deployment. Summed over the pods it is the work in CPUs, which does not change when
  pods are added, so `desired = ceil(sum / 0.7)` gives the right replica count and holds it (an `AverageValue`
  target). 0.7 leaves the headroom in which queueing is still short.
- The admission delay adds what the saturation ratio cannot see. A saturated pod's busy time stops at its CPUs while
  requests pile up in front of it; bursts, a policy that became more expensive and large bodies holding the slots
  show as waiting first. While the p95 is above its target, the work is counted up to `maxBoost` (2) times, so the
  autoscaler adds pods sooner and in bigger steps. Below the target the factor is 1 and the saturation ratio alone
  decides.
- The delay is deliberately not a trigger of its own. The HorizontalPodAutoscaler would scale it as
  `desired = current × p95 / target`, but delay is not proportional to load (near zero below saturation, steep above
  it) and lags by the query window. In a test, a one-minute overload with the delay as a separate `Value` trigger
  took one pod to three while the window still held the overload, then to four after the load had stopped, because
  the stale delay was multiplied by the new replica count.

Choose the delay target from your latency budget and your most common expensive request: a request that costs
`t` of WAF time waits about `t` behind one other such request, so a target below the p99 WAF time of your large-body
requests (`fastwaf_request_duration_seconds`) boosts early. 10 ms suits headers-only and small-body traffic and JSON
bodies up to tens of kilobytes. The WAF time itself is a poor scaling signal: the evaluation slots keep it close to
each request's own CPU cost under load, and shed requests count with almost none. It is available as an optional
trigger in mode `keda` (`wafTime`), as is a request rate per pod (`requestsPerPod`); both are separate triggers, and
the autoscaler follows whichever asks for more replicas.

The default `behavior` scales up without a stabilization window (100 % or 2 pods per 15 s, whichever is more) and
down slowly (after 300 s of lower recommendations, 1 pod or 10 % per minute). A pod that is scaled down stops being
ready, keeps serving for `shutdown.drainSeconds` and then stops, so the gateway moves its traffic first. Keep
`minReplicas` at 2 or more: with one replica, a restart leaves the gateway without a checked host for a few seconds
(see [Failure modes](../concepts/failure-modes.md)).

### KEDA

Needs KEDA 2.18 or later (fallback for `Value` triggers) and a Prometheus that scrapes the data-plane pods with
`namespace` and `pod` labels (the chart's ServiceMonitor, `metrics.serviceMonitor.enabled: true`, gives both):

```yaml
dataplane:
  autoscaling:
    mode: keda
    minReplicas: 2
    maxReplicas: 20
    keda:
      serverAddress: http://prometheus-operated.monitoring.svc:9090
```

The chart renders a `ScaledObject` (and no HorizontalPodAutoscaler of its own; KEDA creates one named
`keda-hpa-fastwaf-dataplane`, so switching between modes never leaves KEDA deleting the chart's HPA) with the
trigger `saturation`: the query above as an `AverageValue` metric with the target
`saturation.target`. If Prometheus cannot be read three times in a row, KEDA keeps the current replica count
(`fallback`, behavior `currentReplicasIfHigher`). `cpuBackstop: true` adds a CPU trigger; it needs metrics-server and counts against the
CPU request, so set `targetCPUUtilizationPercentage` near the limit. Prometheus with authentication: create a KEDA
`TriggerAuthentication` and set `keda.authModes` and `keda.authenticationRef`. With another scrape setup, set
`selector` to the label matchers that select the data-plane pods.

### Prometheus Adapter

```yaml
dataplane:
  autoscaling:
    mode: prometheusAdapter
```

The chart renders a HorizontalPodAutoscaler with one `Pods` metric, `fastwaf_saturation`, target `700m`
(`saturation.target`). Prometheus Adapter must serve it per pod, with the same boost; add this rule to its
configuration (`rules.custom` in the prometheus-adapter Helm chart). The delay target (0.01), the boost limit (2)
and the window live in the rule, not in the chart values:

```yaml
- seriesQuery: 'fastwaf_busy_seconds_total{namespace!="",pod!=""}'
  resources:
    overrides:
      namespace: {resource: namespace}
      pod: {resource: pod}
  name:
    as: fastwaf_saturation
  metricsQuery: >-
    sum by (<<.GroupBy>>) (rate(fastwaf_busy_seconds_total{<<.LabelMatchers>>}[1m]))
    / sum by (<<.GroupBy>>) (fastwaf_cpus{<<.LabelMatchers>>})
    * clamp(histogram_quantile(0.95, sum by (<<.GroupBy>>, le)
    (rate(fastwaf_admission_delay_seconds_bucket{<<.LabelMatchers>>}[1m]))) / 0.01, 1, 2)
```

Check with `kubectl get --raw "/apis/custom.metrics.k8s.io/v1beta1/namespaces/<namespace>/pods/*/fastwaf_saturation"`.
If the adapter is missing, the HorizontalPodAutoscaler keeps the replica count it has and reports
`FailedGetPodsMetric`. `targetMemoryUtilizationPercentage` and `cpuBackstop` add resource metrics as in mode `cpu`.

### Staying on CPU

If neither KEDA nor Prometheus Adapter is available, make the CPU target meaningful: set the CPU request equal to
the limit (then 70 % means 70 % of what the pod can use), or keep the request lower and raise
`targetCPUUtilizationPercentage` to about 70 % of the limit expressed in percent of the request (280 for a 500m
request and a 1 CPU limit).

## Rate limits and replicas

[Local rate limits](../concepts/pipeline.md#rate-limits) count in each data-plane pod: the pods share no counters.
The gateway spreads requests over the pods, so with N replicas one client can get up to N times `requests` per
`period` through, and N times `burst` at once. How close it gets to N times depends on the gateway: Envoy balances
each ext_proc stream over the data-plane pods, so a client sending many requests reaches about N times quickly;
Traefik reuses its connections to the forward-auth address, so a client may stay on fewer pods.

Size a limit for the replicas you normally run: to allow a client about R requests per period in total, set
`requests` (and `burst`) to R divided by the replica count, rounded up. Autoscaling changes the effective limit with
the replica count: sized for the minimum replicas, the limit is looser when the data plane scales out; sized for the
maximum, it is stricter while fewer pods run. A new pod starts with empty counters and a removed pod's counters are
gone; the other pods keep theirs. Where the exact number matters (a login endpoint, a paid quota), pin the data-plane
replicas for that installation or rely on the gateway's own global rate limiting; the Enterprise
[shared rate limits](../guides/shared-rate-limits.md) count across pods.

`Route` limits multiply the same way: a route limit of 1000 per second lets about 1000 per second through each pod.

Memory: plan about 128 bytes per key. A key takes 33 bytes of a hash table bucket, the tables keep between 1.1 and
2.3 buckets per key, and allocator overhead comes on top; a full table of 65,536 keys measured about 7.5 MiB of resident
memory. Each limit of each effective policy keeps its own table of at most `rateLimits.maxKeysPerLimit` keys (65,536),
and all tables of a pod together hold at most `rateLimits.maxKeys` keys (1,048,576, about 128 MiB). When the pod's
budget is spent, a new key first replaces the oldest keys of its table; a table with nothing to replace counts the new
key in an overflow bucket that all such keys of that table share, so they are limited together until room frees up
(`fastwaf_rate_limit_overflow_total`). `Route` limits need one key per binding. `fastwaf_rate_limit_keys` shows the
keys held, and a rising `fastwaf_rate_limit_evictions_total` means a table was full while its keys were still counting
(an evicted key starts again with a full burst). IPv6 clients count by their /64 prefix, so rotating addresses inside
a prefix neither escapes a limit nor fills the table.

Size `rateLimits.maxKeys` from the data-plane memory limit: the default fits in a 1Gi limit with room for the rule
sets and buffers. Many policies with client-keyed limits (for example 200 route policies that each inherit three
`ClientIP` limits make 600 tables) can need more keys than the default budget; raise it together with the memory
limit, or lower `maxKeysPerLimit` so that busy tables evict their quiet keys sooner. Both settings go in
`dataplane.config.rateLimits` of the chart.

CPU: a policy without rate limits pays nothing. Each limit costs about 0.1 µs per request (a keyed hash, a short lock
on one of 16 shards); three limits added about 0.3 µs to a headers-only GET in the engine benchmark, under 3 % of
its cost with the base rules and under 1 % with the CRS. Run the latency harness with
`FASTWAF_LATENCY_RATE_LIMITS=1` to measure on your hardware.

## Limits you can tune

| Setting | Default | Notes |
|---|---|---|
| `bodyLimits.maxBodyBytes` | 1Mi (range 1Ki to 16Mi) | raises the gateway buffer too (largest value + 1 MiB per Gateway; route-level policies up to `maxTenantBodyBytes`, default 4 MiB, or the Gateway policy's override) |
| `bodyLimits.decompression.maxBytes`, `maxRatio` | 8Mi, 100 | |
| `limits.maxHeaders`, `maxHeaderBytes`, `maxTotalHeaderBytes` | 100, 16Ki, 64Ki | |
| `limits.maxArgs` | 1000 (max 100000) | |
| `limits.json.*` | depth 32, 1000 keys per object, 10000 array items, 1Mi per string | |
| `limits.multipart.*` | 100 parts, 4Ki part headers, 255-byte filenames | |
| `timeouts.messageTimeout` | 200ms (50ms to 5s) | written into the gateway glue; an evaluation ends at 75 % of it, on every gateway |
| Streams per data-plane pod | 10000 (`grpc.maxStreams`) | more are refused with `RESOURCE_EXHAUSTED` and the gateway applies its fail mode |
| Concurrent evaluations per pod | CPUs of the pod (`evaluation.maxConcurrent`) | the rest wait in a queue of 256 (`maxQueued`) for up to 100 ms (`queueTimeoutMillis`), then get `overloaded` |
| OpenAPI sources per policy | 16 | |
| API model of a policy, all sources together | 24 MiB | also the limit of its rule set |
| Different API models per namespace | 96 MiB | |
| Exclusions, static rules, virtual patches per policy | 512, 256, 256 | |
| Rate limits per policy, keys per limit and pod | 16, 65,536 | the least recently seen keys go first when a table is full |
| CVE rule packs per policy, rules per pack, pack rules per policy | 16, 256, 1024 | |

## Controller

The controller is not on the request path. Two replicas give fast failover (lease 15 s). Compilation of very large
specifications is serialized (`sources.maxConcurrentLargeImports: 1`), which bounds memory during reconcile.
A compiled rule set takes many times the size of its document. The controller keeps the built-in one and up to 128 MiB of
rule sets and API models of policies in compiled form, shared between the namespaces, and drops those that were not used
for ten minutes; a `FastWafRuleSet` is checked on its own, and nothing of the check stays in memory.
Limit the controller's scope with `controller.config.watchNamespaces` on large shared clusters.

In clusters where teams create their own objects, limit how many each namespace may have with a Kubernetes
`ResourceQuota`, for example `count/fastwafpolicies.fastwaf.franshub.io` and
`count/httproutes.gateway.networking.k8s.io`. The controller keeps all of them in memory.
