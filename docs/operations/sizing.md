# Sizing and limits

## Defaults

| | Controller | Data plane |
|---|---|---|
| Replicas | 2 (one leader) | 2 (all serve); a PodDisruptionBudget `minAvailable: 1` from 2 replicas |
| Requests | 100m CPU, 256Mi | 500m CPU, 256Mi |
| Limits | 1 CPU, 1Gi | 2 CPU, 1Gi |
| Autoscaling | | `dataplane.autoscaling` (disabled; 2 to 10 replicas, CPU 70 % when enabled) |

Rolling updates use `maxUnavailable: 0`, so capacity is kept during upgrades.

## Data-plane memory

Keep the memory limit above `snapshot.objectCacheBytes` (512 MiB by default) plus the compiled policies. A rule set
and large OpenAPI documents are compiled in memory; compiled policies are shared by digest between policies that use
the same specification or rule set. If you import very large specifications (several megabytes of JSON), raise
the memory limit and watch `fastwaf_snapshot_bytes`.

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
- A large JSON body with the CRS can use most of the default 50 ms CPU budget on a slow core. If you accept such
  bodies, raise `timeouts.requestCpuBudget`, lower `bodyLimits.maxBodyBytes`, or skip signatures on operations whose
  bodies are validated by an OpenAPI schema.

To measure on your own hardware, run the ignored latency harness, which prints p50, p99 and throughput per input
class and rule set:

```sh
cargo test --release -p fastwaf-engine --test latency -- --ignored --nocapture
```

`FASTWAF_LATENCY_FILTER` selects rows (for example `crs-pl2` or `json-64k`). Building with `--features profile`
adds a per-section breakdown (transform chains, automaton scans, single rules, detectors).

Scale data-plane replicas horizontally; they share nothing. The per-request CPU budget (`timeouts.requestCpuBudget`, default
50 ms) bounds the worst case for any single request. It counts CPU time, so it does not depend on load.

Each pod evaluates at most one request per CPU of its limit at a time (`dataplane.config.evaluation.maxConcurrent`,
detected from the cgroup CPU quota) and queues the rest for up to `queueTimeoutMillis` (100 ms). Queueing keeps the
latency of each request close to its own CPU time; a growing `fastwaf_eval_queue_wait_seconds` or any
`fastwaf_eval_rejected_total` means the pods need more CPU or replicas. Give the data plane whole CPUs as limits
(for example `1` or `2`); a fractional limit is rounded up to the next slot.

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
replicas for that installation or rely on the gateway's own global rate limiting; the Enterprise distributed limiter
(later release) counts across pods.

`route` limits multiply the same way: a route limit of 1000 per second lets about 1000 per second through each pod.

Memory: each limit keeps at most 65,536 keys per pod at about 40 bytes each (under 3 MiB per limit at the cap);
`route` limits need one key per binding. `fastwaf_rate_limit_keys` shows the keys held, and a rising
`fastwaf_rate_limit_evictions_total` means a table was full while its keys were still counting (an evicted key
starts again with a full burst). IPv6 clients count by their /64 prefix, so rotating addresses inside a prefix
neither escapes a limit nor fills the table.

CPU: a policy without rate limits pays nothing. Each limit costs about 0.1 µs per request (a keyed hash, a short lock
on one of 16 shards); three limits added about 0.3 µs to a headers-only GET in the engine benchmark, under 3 % of
its cost with the base rules and under 1 % with the CRS. Run the latency harness with
`FASTWAF_LATENCY_RATE_LIMITS=1` to measure on your hardware.

## Limits you can tune

| Setting | Default | Notes |
|---|---|---|
| `bodyLimits.maxBodyBytes` | 1Mi (range 1Ki to 16Mi) | raises the gateway buffer too (largest value + 1 MiB per Gateway; route-level policies up to `maxTenantBodyBytes`, default 4 MiB, or the Gateway policy's override) |
| `bodyLimits.decompression.maxBytes`, `maxRatio` | 8Mi, 100 | |
| `limits.maxHeaders`, `maxHeaderBytes`, `maxTotalHeaderBytes` | 100, 8Ki, 64Ki | |
| `limits.maxArgs` | 1000 (max 100000) | |
| `limits.json.*` | depth 32, 1000 keys per object, 10000 array items, 1Mi per string | |
| `limits.multipart.*` | 100 parts, 4Ki part headers, 255-byte filenames | |
| `timeouts.messageTimeout` | 200ms (50ms to 5s) | written into the gateway glue |
| Streams per data-plane pod | 10000 (`grpc.maxStreams`) | more are refused with `RESOURCE_EXHAUSTED` and the gateway applies its fail mode |
| Concurrent evaluations per pod | CPUs of the pod (`evaluation.maxConcurrent`) | the rest wait in a queue of 256 (`maxQueued`) for up to 100 ms (`queueTimeoutMillis`), then get `overloaded` |
| OpenAPI sources per policy | 16 | |
| Exclusions, static rules, virtual patches per policy | 512, 256, 256 | |
| Rate limits per policy, keys per limit and pod | 16, 65,536 | the least recently seen keys go first when a table is full |
| CVE rule packs per policy, rules per pack, pack rules per policy | 16, 256, 1024 | |

## Controller

The controller is not on the request path. Two replicas give fast failover (lease 15 s). Compilation of very large
specifications is serialized (`sources.maxConcurrentLargeImports: 1`), which bounds memory during reconcile.
Limit the controller's scope with `controller.config.watchNamespaces` on large shared clusters.
