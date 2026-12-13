# CLI

One binary, `fastwaf`, in both images. Both editions have the same subcommands and configuration.

```
fastwaf <command>
```

| Command | Purpose |
|---|---|
| `fastwaf controller` | run the controller (leader-elected) |
| `fastwaf dataplane` | run the data plane (ext_proc, ext_authz, forward-auth, admin) |
| `fastwaf crd` | print the `FastWafPolicy` CustomResourceDefinition |
| `fastwaf snapshot build` | compile a development policy and OpenAPI specs into a snapshot directory |
| `fastwaf rules gate` | check CVE rule packs against attack samples, variants, legitimate corpora, the CRS baseline and a time budget |
| `fastwaf version` | print the version and edition |

!!! note "Not in 0.1"
    Offline compile and test commands (`compile`, `test`, `conformance`, `glue`, `migrate`, `snapshot inspect`,
    `check-config`) are planned but not part of the 0.1 binary. Use the controller status, events and
    `kubectl get ... -l app.kubernetes.io/managed-by=fastwaf` to see what was generated.

## fastwaf dataplane

```sh
fastwaf dataplane [--config PATH] [--snapshot-dir DIR] [--snapshot-poll-millis N]
                  [--listen-grpc ADDR] [--listen-http ADDR] [--listen-admin ADDR]
                  [--drain-seconds N] [--log-format json|text]
```

`--config` defaults to `/etc/fastwaf/dataplane.yaml` (environment `FASTWAF_CONFIG`). Flags override the file.
`--snapshot-dir` loads snapshots from a directory instead of the controller push (development and tests).
A configuration error exits with code 2 and a message naming the YAML path.

### Data-plane configuration

Unknown keys are rejected. On Kubernetes the chart renders this file from `dataplane.config`.

| Key | Default | Meaning |
|---|---|---|
| `listen.grpc`, `listen.http`, `listen.snapshot`, `listen.admin` | `0.0.0.0:9002`, `:8081`, `:9444`, `:9090` | listen addresses (use `[::]` on IPv6-only clusters) |
| `tls.gateway.*` | disabled | reserved; `enabled: true` is refused in 0.1 |
| `tls.snapshot.certFile`, `keyFile`, `caFile` | `/etc/fastwaf/tls/tls.crt`, `tls.key`, `ca.crt` | internal mTLS material (reloaded every 60 s) |
| `tls.snapshot.controllerSan` | `fastwaf-controller.fastwaf-system.svc` | the only accepted controller identity |
| `grpc.maxMessageBytes` | 17825792 (17 MiB) | must exceed 16 MiB |
| `grpc.maxConcurrentStreamsPerConnection` | 1024 | |
| `grpc.maxStreams` | 10000 | concurrent streams per pod; more are refused |
| `grpc.keepaliveSeconds` | 30 | |
| `http.maxBodyBytes` | 16777216 | forward-auth body maximum (1 byte to 64 MiB) |
| `http.maxHeaderBytes` | 65536 | |
| `http.requestTimeoutSeconds` | 10 | |
| `adapters.order` | `[envoy-gateway, kgateway, istio]` | order in which ext_proc mapping adapters are tried |
| `snapshot.source` | `sink` | `sink` (controller push) or `dir` |
| `snapshot.objectCacheBytes` | 536870912 | object cache (512 MiB) |
| `snapshot.maxObjectBytes` | 67108864 | |
| `snapshot.noSnapshotAction` | `failClosed` | `failClosed` or `allow` before the first snapshot |
| `snapshot.dir`, `snapshot.pollMillis` | | for `source: dir` |
| `evaluation.maxConcurrent` | `0` (auto) | requests evaluated at once; `0` uses the CPUs available to the pod (the cgroup v2 `cpu.max` quota rounded up, else the host's available parallelism), at most 4096 |
| `evaluation.maxQueued` | 256 | evaluations waiting for a slot (FIFO); beyond it a request gets `overloaded` at once; `0` disables the queue |
| `evaluation.queueTimeoutMillis` | 100 | longest wait for a slot (1 to 60000); the per-message deadline also bounds it; a request that waits longer gets `overloaded` |
| `evaluation.wallCeilingMillis` | 1000 | wall-clock safety net for one request's evaluation (1 to 600000), never below the policy's `timeouts.requestCpuBudget`; queue wait is not counted |
| `audit.stdout` | `true` | audit log to stdout |
| `testMode.enabled`, `testMode.ftwMarkers` | `false` | for the [CRS harness](../operations/crs-ftw.md); never in production |
| `shutdown.drainSeconds` | 15 | readiness goes false, existing streams continue |
| `logFormat` | `json` | `json` or `text` |

How the request budget works: `timeouts.requestCpuBudget` in the policy counts the CPU time the request's own
evaluation used (per-thread CPU clock of each evaluation step), not wall time, so concurrent requests on a shared CPU
quota do not use up each other's budget. Evaluations beyond `evaluation.maxConcurrent` wait in the queue instead of
sharing the CPU, which keeps per-request latency close to the request's own CPU time. `evaluation.wallCeilingMillis`
stops an evaluation that makes no progress, and the per-message deadline (75 % of `timeouts.messageTimeout`) still
bounds every gateway message. See [failure modes](../concepts/failure-modes.md).

Environment: `FASTWAF_CONFIG`, `FASTWAF_LOG_FORMAT`, `POD_NAME`, `POD_NAMESPACE`, `POD_UID` (downward API, required on
Kubernetes), `RUST_LOG`.

## fastwaf controller

```sh
fastwaf controller [--config PATH]
```

Default `/etc/fastwaf/controller.yaml`. On Kubernetes the chart renders it from `controller.config`.

| Key | Default | Meaning |
|---|---|---|
| `controllerName` | `fastwaf.franshub.io/controller` | name in `status.ancestors[].controllerName` |
| `watchNamespaces` | `[]` (cluster-wide) | also `FASTWAF_WATCH_NAMESPACES` (comma list) |
| `glueNamespaces` | `[]` (= `watchNamespaces`) | with `watchNamespaces` only: namespaces where the controller writes policy and Gateway glue (the chart grants write rights there only); rejected without `watchNamespaces` |
| `installationId` | controller namespace | value of the `fastwaf.franshub.io/installation` label on glue; leftover glue is deleted only when it carries this id |
| `maxTenantBodyBytes` | 4194304 (4 MiB) | ceiling for route-level contributions to a Gateway's buffer object when the Gateway's own policy sets no `overrides.bodyLimits.maxBodyBytes`; 1 KiB to 16 MiB |
| `dataPlane.service`, `podSelector`, `grpcPort`, `httpPort`, `snapshotPort`, `adminPort`, `clusterDomain` | `fastwaf-dataplane`, `app.kubernetes.io/component=dataplane`, 9002, 8081, 9444, 9090, `cluster.local` | where glue points and which pods receive snapshots |
| `gateways.envoyGateway`, `kgateway`, `istio`, `traefik` | `auto` | `auto`, `on`, `off` (quote `"off"` in YAML) |
| `traefik.routeAttachment` | `manual` | `manual` or `patch` |
| `istio.rootNamespace` | `istio-system` | Istio mesh root namespace; with `watchNamespaces`, `EnvoyFilter` rights there only when `glueNamespaces` lists it |
| `targetConditions` | `true` | write `FastWafPolicyAffected` on Gateways |
| `unmapped.action` | `baseline` | `baseline`, `failClosed` or `allow` for requests with no policy |
| `sources.fileRoot`, `maxSpecBytes`, `maxConcurrentLargeImports` | `/etc/fastwaf/specs`, 8 MiB, 1 | OpenAPI import; a `file` source path starts with the policy's namespace (`<fileRoot>/<namespace>/...`) |
| `sources.fileSourcesSharedDirs` | `[]` | directory names under `fileRoot` that policies of every namespace may read |
| `cvePacks.configMap`, `default` | `fastwaf-cve-packs`, `on` | ConfigMap in the controller namespace with one CVE rule pack per key; `on` applies every pack to every policy and the baseline policy, `off` only through `virtualPatchRefs` (the chart sets both from `cvePacks.*`) |
| `license.secretName`, `key` | `fastwaf-license`, `license.json` | Enterprise only |
| `leaderElection.leaseName`, `leaseSeconds`, `renewSeconds`, `retrySeconds` | `fastwaf-controller`, 15, 10, 2 | `retry < renew < lease` |
| `listen.admin` | `0.0.0.0:9090` | metrics and health |
| `tls.snapshot.certFile`, `keyFile`, `caFile` | as above | |
| `reconcile.debounceMillis`, `resyncSeconds`, `statusMillis` | 200, 60, 2000 | |
| `logFormat` | `json` | |

## fastwaf crd

Prints the CRD that is also shipped as `deploy/crds/fastwafpolicies.yaml`.

## fastwaf snapshot build

```sh
fastwaf snapshot build --policy dev-policy.yaml --openapi orders.yaml --out ./snapshot
```

Compiles a development policy and specifications into a snapshot directory that a data plane can load with
`--snapshot-dir`. It prints a JSON summary (manifest digest, sequence, objects). It is meant for tests and
local experiments, not for production delivery.

## fastwaf rules gate

```sh
fastwaf rules gate --pack PACK.yaml [--pack ...] [--samples SAMPLES.yaml ...] [--variants VARIANTS.json ...]
                   [--corpus DIR ...] [--crs-baseline [--crs-paranoia 1-4]]
                   [--budget-us N [--budget-iterations N]] [--report REPORT.json]
```

The gate a [CVE rule pack](../concepts/cve-packs.md) passes before it ships. All packs given are loaded together
and lowered into virtual patches as the controller does, and every request is driven through the same request
pipeline as the data plane (path normalization, query, cookies, JSON, form and multipart bodies). Rules in the
`count` stage are evaluated as `block`.

| Flag | Meaning |
|---|---|
| `--pack` | pack file (repeatable); every pack must load with no error and every rule needs an attack sample |
| `--samples` | match-sample file, the format of `rules/cve/samples/` (repeatable): every `attack` entry must block with reason `virtual_patch` and its `rule` among the findings; every `legitimate` entry must pass |
| `--variants` | generated equivalent spellings, same format (`.json` or YAML; entries may add `variant` and `of`); checked like attack samples and counted per `variant` |
| `--corpus` | directory of legitimate traffic for one product (repeatable; format below): no request may be blocked or matched by any rule of any pack |
| `--crs-baseline` | also replay every corpus against the embedded OWASP CRS v4.31.0 alone (no packs, default threshold 5); a block fails the gate as a corpus problem unless every rule that scored is in the file's `crsExpected` (an expected CRS false positive, counted per rule). Attack samples, variants and legitimate samples are replayed too and counted for information |
| `--crs-paranoia` | paranoia level of the baseline (detection and blocking), default 1 |
| `--budget-us` | per-rule budget: the mean extra time one rule adds to a request, in microseconds, over every request given. The report adds p99, the slowest request and a few synthetic long inputs |
| `--budget-iterations` | timing repetitions per request, the minimum is kept (default 20) |
| `--report` | write the full JSON report: every failing request with its verdict and rule ids, hits per rule per corpus, CRS counts (expected false positives per rule and the blocks behind them), timings |

A request is a string `METHOD target` or a mapping:

```yaml
- "GET /api/articles?filters[title][$contains]=hello"
- method: POST
  target: /api/articles
  headers:
    - [content-type, application/json]
  body: '{"data":{"title":"Hello"}}'
```

A corpus directory holds YAML or JSON files with `product` and a `requests` list of such entries. Requests that
do not set them get a browser `user-agent` and an `accept` header, a `content-length` for a body, the authority
`app.example.com` and the client address `198.51.100.7`. A corpus file may also carry the settings of the product
it describes; they apply to that file's requests only:

```yaml
product: gitlab
contentTypes:
  - application/x-git-upload-pack-request
  - application/x-git-receive-pack-request
crsExpected:
  - rule: "930130"
    reason: "Git smart HTTP paths end in .git/info/refs, .git/git-upload-pack and .git/git-receive-pack"
requests:
  - "GET /example-group/example-project.git/info/refs?service=git-upload-pack"
```

| Key | Meaning |
|---|---|
| `contentTypes` | media ranges (`type/subtype`, `type/*`, `type/*+suffix`) allowed for request bodies in addition to the built-in list, as an operator protecting the product sets them in `bodyLimits.allowedContentTypes`. The gate uses the built-in list plus these for the file's requests, both for the packs and for the CRS baseline; at most 21 extra ranges (32 in all) |
| `crsExpected` | CRS rules that are known false positives on this product's legitimate traffic, each with a one-line `reason`. A request the CRS baseline blocks only through these rules is reported as an expected CRS false positive and does not fail the gate; a block where any other rule scores, or a block for another reason (protocol, content type), still fails. Ids must be rules of the embedded CRS; entries no request needed are listed in the summary |

A short summary goes to stdout. Exit code 0 when every check passes, 1 when one fails, 2 for an input error
(unreadable or malformed samples, variants or corpora, invalid flags).

## Exit codes

0 success, 1 runtime failure (for `rules gate`: a check failed), 2 configuration or input error.
