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

Scale data-plane replicas horizontally; they share nothing. The per-request CPU budget (`timeouts.requestCpuBudget`, default
50 ms) bounds the worst case for any single request.

## Limits you can tune

| Setting | Default | Notes |
|---|---|---|
| `bodyLimits.maxBodyBytes` | 1Mi (range 1Ki to 16Mi) | raises the gateway buffer too (largest value + 1 MiB per Gateway) |
| `bodyLimits.decompression.maxBytes`, `maxRatio` | 8Mi, 100 | |
| `limits.maxHeaders`, `maxHeaderBytes`, `maxTotalHeaderBytes` | 100, 8Ki, 64Ki | |
| `limits.maxArgs` | 1000 (max 100000) | |
| `limits.json.*` | depth 32, 1000 keys per object, 10000 array items, 1Mi per string | |
| `limits.multipart.*` | 100 parts, 4Ki part headers, 255-byte filenames | |
| `timeouts.messageTimeout` | 200ms (50ms to 5s) | written into the gateway glue |
| Streams per data-plane pod | 10000 (`grpc.maxStreams`) | more are refused with `RESOURCE_EXHAUSTED` and the gateway applies its fail mode |
| OpenAPI sources per policy | 16 | |
| Exclusions, static rules, virtual patches per policy | 512, 256, 256 | |
| CVE rule packs per policy, rules per pack, pack rules per policy | 16, 256, 1024 | |

## Controller

The controller is not on the request path. Two replicas give fast failover (lease 15 s). Compilation of very large
specifications is serialized (`sources.maxConcurrentLargeImports: 1`), which bounds memory during reconcile.
Limit the controller's scope with `controller.config.watchNamespaces` on large shared clusters.
