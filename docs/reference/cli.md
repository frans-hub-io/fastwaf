# CLI

One binary, `fastwaf`, in both images. Both editions have the same subcommands and configuration.

```
fastwaf <command>
```

| Command | Purpose |
|---|---|
| `fastwaf controller` | run the controller (leader-elected) |
| `fastwaf dataplane` | run the data plane (ext_proc, ext_authz, forward-auth, admin) |
| `fastwaf compile` | compile policies offline as the controller does and print the status it would write |
| `fastwaf test` | run the requests of a HAR file through the compiled policy and print each decision |
| `fastwaf conformance` | generate per-endpoint positive and negative go-ftw tests from a policy's OpenAPI specs |
| `fastwaf migrate ingress-nginx` | translate ingress-nginx ModSecurity settings into `FastWafPolicy` objects |
| `fastwaf migrate config-maps` | turn manifests that keep specifications and rules in ConfigMaps, and rule files, into FastWAF objects |
| `fastwaf migrate v1beta1` | rewrite FastWAF manifests of 0.4 into the current format |
| `fastwaf glue` | print the gateway objects and the manual steps the controller would write for a policy |
| `fastwaf check-config` | validate a role's configuration and environment without starting it |
| `fastwaf explain` | explain an audit log line: decision, deciding step, rules, fields, evidence and a scoped exclusion to review |
| `fastwaf apis` | list the endpoints that `apiDiscovery` recorded, or draft an OpenAPI document |
| `fastwaf scripts` | list the scripts of the pages that `pageScripts` watches, or draft the list of a policy |
| `fastwaf watch` | print requests as they are decided, allowed ones included, from every pod |
| `fastwaf mcp` | run the read-only MCP server for AI agents (stdio or Streamable HTTP) |
| `fastwaf feed sync` | check the [rule feed](../operations/rule-feed.md) once and install its rule packs; the chart runs it as a CronJob |
| `fastwaf feed verify FILE --key PEM` | verify a downloaded feed and list what it holds, without a cluster |
| `fastwaf crd` | print the CustomResourceDefinitions |
| `fastwaf snapshot build` | compile a development policy and OpenAPI specs into a snapshot directory |
| `fastwaf snapshot inspect` | print a snapshot's manifest and objects and verify every digest |
| `fastwaf rules gate` | check CVE rule packs against attack samples, variants, legitimate corpora, the CRS baseline and a time budget |
| `fastwaf version` | print the version and edition |

The Enterprise image adds `fastwaf console` (`serve`, `migrate`, `check-config`, and `change verify|apply` for [approved changes](../operations/console.md#change-approval), and `evidence verify` for [compliance reports](../operations/console.md#compliance-evidence)) for the
[console](../operations/console.md), and `fastwaf check-config --role console`. Edition binaries add such subcommands
to the same parser through `fastwaf::Wiring::commands` and `Wiring::check_config_roles`, so they appear in
`fastwaf --help` and share its error handling; the Community subcommands stay the same in every edition.

The offline commands (`compile`, `test`, `conformance`, `glue`) need no cluster: they run the controller's own
target analysis, source resolution, merge, lowering and compile checks over files, and load the result with the data
plane's own snapshot builder, so what they print is what the cluster would do with the same objects.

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
| `tls.gateway.enabled` | `false` | serve the gateway-facing listeners over TLS, see [gateway TLS](../operations/gateway-tls.md) |
| `tls.gateway.certFile`, `keyFile` | null | server certificate and key; required when enabled |
| `tls.gateway.clientCaFile` | null | when set, client certificates are requested and verified against this CA |
| `tls.gateway.clientAuth` | `required` | `required` or `optional` (only with `clientCaFile`; `optional` accepts a connection without a certificate, a presented certificate is still verified) |
| `tls.gateway.clientSans` | `[]` | exact DNS SANs accepted on client certificates; empty means any certificate from the CA |
| `tls.gateway.listeners` | `[grpc, http]` | listeners served over TLS: `grpc` (9002) and `http` (8081) |
| `tls.gateway.reloadSeconds` | 10 | poll interval of the three files (1 to 3600); new connections use new files, open connections keep theirs |
| `tls.gateway.handshakeTimeoutSeconds` | 10 | 1 to 60 |
| `clientIp.trustedProxies` | `[]` | CIDRs of the proxies in front of the gateway; at most 64; `0.0.0.0/0` and `::/0` are refused; see [Client IP](../concepts/client-ip.md) |
| `clientIp.trustedHops` | 0 | 0 to 16, hops trusted by position, counting the gateway's peer as the first |
| `clientIp.header` | `xForwardedFor` | `xForwardedFor`, `forwarded`, `xRealIp` or `custom` |
| `clientIp.customHeader` | empty | with `header: custom`, a lowercase header name such as `cf-connecting-ip` |
| `clientIp.proxyProtocol` | `false` | the gateway listener receives PROXY protocol (labels the source only) |
| `clientIp.gateways` | `{}` | per gateway kind (`envoy-gateway`, `kgateway`, `istio`, `traefik`, `external-auth`): the same keys without `gateways`, replacing the defaults for that kind |
| `clientIp.istioGateways` | `[]` | rules of single Istio Gateways: `namespace`, `name` and `rule`, replacing the rule of the kind |
| `tls.snapshot.certFile`, `keyFile`, `caFile` | `/etc/fastwaf/tls/tls.crt`, `tls.key`, `ca.crt` | internal mTLS material (reloaded every 60 s) |
| `tls.snapshot.controllerSan` | `fastwaf-controller.fastwaf-system.svc` | the exact SAN of the controller identity (with the CA in `caFile`) |
| `tls.snapshot.console.caFile`, `tls.snapshot.console.san` | empty (disabled) | the console identity on the internal listener: the CA that issues the console collector certificate (the previous CA too during rotation, at most two certificates) and the collector certificate's exact SAN; both or neither; see [internal listener identities](../operations/security.md#internal-listener-identities) |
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
| `snapshot.noSnapshotAction` | `gateway` | before the first snapshot: `gateway` (ext_proc and ext_authz calls fail with gRPC `UNAVAILABLE` so the gateway applies each route's fail mode; forward-auth answers 503), `failClosed` (503 on every route) or `allow` (every route passes); see [failure modes](../concepts/failure-modes.md#before-the-first-snapshot) |
| `snapshot.dir`, `snapshot.pollMillis` | | for `source: dir` |
| `evaluation.maxConcurrent` | `0` (auto) | requests evaluated at once; `0` uses the CPUs available to the pod (the cgroup v2 `cpu.max` quota rounded up, else the host's available parallelism), at most 4096 |
| `evaluation.maxQueued` | 256 | evaluations waiting for a slot (FIFO); beyond it a request gets `overloaded` at once; `0` disables the queue |
| `evaluation.queueTimeoutMillis` | 100 | longest wait for a slot (1 to 60000); the per-message deadline also bounds it; a request that waits longer gets `overloaded` |
| `evaluation.wallCeilingMillis` | 1000 | wall-clock safety net for one request's evaluation (1 to 600000), never below the policy's `timeouts.requestCpuBudget`; queue wait is not counted |
| `rateLimits.maxKeysPerLimit` | 65536 | keys one rate limit of one effective policy tracks per pod (1024 to 1048576); the least recently seen go first |
| `rateLimits.maxKeys` | 1048576 | keys all rate limits of the pod track together (`maxKeysPerLimit` to 67108864), about 128 bytes each; see [sizing](../operations/sizing.md) |
| `audit.stdout` | `true` | audit log to stdout |
| `testMode.enabled`, `testMode.ftwMarkers` | `false` | for the [CRS harness](../operations/crs-ftw.md); never in production |
| `shutdown.drainSeconds` | 15 | readiness goes false, existing streams continue |
| `logFormat` | `json` | `json` or `text` |
| `plugins` | `{}` | settings of registered plugins, by plugin id; each plugin validates its own object, and a key no registered plugin claims fails start-up (the Community binary registers none) |

How the request budget works: `timeouts.requestCpuBudget` in the policy counts the CPU time the request's own
evaluation used (per-thread CPU clock of each evaluation step), not wall time, and grows with the received body, so
concurrent requests on a shared CPU quota do not use up each other's budget. Evaluations beyond
`evaluation.maxConcurrent` wait in the queue instead of sharing the CPU, which keeps per-request latency close to the
request's own CPU time. `evaluation.wallCeilingMillis` stops an evaluation that makes no progress, and the per-message
deadline (75 % of `timeouts.messageTimeout`) still bounds the evaluation of every gateway message. See
[failure modes](../concepts/failure-modes.md).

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
| `traefik.allowPatch` | `false` | the controller may patch HTTPRoutes, so a `FastWafInstallation` may choose `patch` (set by the chart) |
| `istio.rootNamespace` | `istio-system` | Istio mesh root namespace; with `watchNamespaces`, `EnvoyFilter` rights there only when `glueNamespaces` lists it |
| `targetConditions` | `true` | write `FastWafPolicyAffected` on Gateways |
| `unmapped.action` | `baseline` | `baseline`, `failClosed` or `allow` for requests with no policy |
| `sources.fileRoot`, `maxSpecBytes`, `maxConcurrentLargeImports` | `/etc/fastwaf/specs`, 8 MiB, 1 | OpenAPI import; a `file` source path starts with the policy's namespace (`<fileRoot>/<namespace>/...`) |
| `sources.fileSourcesSharedDirs` | `[]` | directory names under `fileRoot` that policies of every namespace may read |
| `cvePacks.default`, `source`, `packs` | `on`, `builtin`, `{}` | `on` applies every labelled CVE rule pack of the controller namespace to every policy and the baseline policy, `off` only through `virtualPatchRefs`; `builtin` lets the controller install its own packs, `external` leaves them to you; `packs.<name>.enabled` and `action` (`Block` or `Log`) per shipped pack (the chart sets these from `cvePacks.*`) |
| `license.secretName`, `key` | `fastwaf-license`, `license.json` | Enterprise only |
| `leaderElection.leaseName`, `leaseSeconds`, `renewSeconds`, `retrySeconds` | `fastwaf-controller`, 15, 10, 2 | `retry < renew < lease` |
| `listen.admin` | `0.0.0.0:9090` | metrics and health |
| `tls.snapshot.certFile`, `keyFile`, `caFile` | as above | |
| `reconcile.debounceMillis`, `resyncSeconds`, `statusMillis` | 200, 60, 2000 | |
| `logFormat` | `json` | |

## fastwaf crd

Prints the CRDs of `FastWafPolicy`, `FastWafApiSpec`, `FastWafRuleSet` and `FastWafInstallation`, which are also shipped in
`deploy/crds/`.

## fastwaf snapshot build

```sh
fastwaf snapshot build --policy dev-policy.yaml --openapi orders.yaml --out ./snapshot
```

Compiles a development policy and specifications into a snapshot directory that a data plane can load with
`--snapshot-dir`. It prints a JSON summary (manifest digest, sequence, objects). It is meant for tests and
local experiments, not for production delivery.

## Offline inputs

`compile`, `test`, `conformance` and `glue` take the same inputs:

```sh
fastwaf <command> --policy FILE|DIR [--policy ...] [--spec [NAME=]FILE ...]
                  [--config controller.yaml] [--gateway-kind envoy-gateway|kgateway|istio|traefik]
                  [--namespace NS] [--dataplane-namespace NS] [--file-root DIR] [--cve-packs FILE|DIR ...]
```

| Flag | Meaning |
|---|---|
| `--policy` | YAML or JSON, multi-document; a directory reads every `.yaml`, `.yml` and `.json` file. Besides `FastWafPolicy` objects it may hold the `GatewayClass`, `Gateway`, `HTTPRoute`, `GRPCRoute`, `ReferenceGrant`, `FastWafApiSpec`, `FastWafRuleSet`, `FastWafInstallation` and `Namespace` (labels for listener `allowedRoutes` selectors) objects the policies use, Envoy Gateway `ClientTrafficPolicy`/`BackendTrafficPolicy` objects, and kgateway `ListenerPolicy`, `GatewayExtension` and `TrafficPolicy` objects (your own extensions are checked for fail-open, see [kgateway](../gateways/kgateway.md#your-own-gatewayextensions)); other kinds are ignored with a note |
| `--spec` | an OpenAPI document standing in for an `openapi.sources[]` entry: `NAME=FILE` names the source; a bare `FILE` matches a source whose `apiSpecRef` name, `file` path or name (the file stem) equals the file name. A policy that names no source gets every `--spec` file as a `file` source of `defaults` |
| `--config` | controller configuration (data-plane Service, `traefik.routeAttachment`, `unmapped.action`, gateway switches, `cvePacks.default`); default: the built-in defaults. The environment is not read |
| `--gateway-kind` | the kind of gateway that stand-in GatewayClasses get (default `envoy-gateway`) |
| `--namespace` | namespace of input objects that name none (default `default`) |
| `--dataplane-namespace` | namespace of the data plane the glue points at (default `fastwaf-system`) |
| `--file-root` | root of `file` sources (default: the directory of the first `--policy`); paths start with the policy's namespace, as in the cluster |
| `--cve-packs` | CVE rule packs installed with FastWAF, as pack files (for example `rules/cve`) or `FastWafRuleSet` objects; default: none |

What differs from a cluster, printed as `note:` lines on stderr:

- A Gateway, HTTPRoute or GRPCRoute that a policy targets but the input lacks is stood in by a minimal object: a
  Gateway of class `fastwaf-offline` with an `http` listener on port 80 that admits routes of every namespace, a route with one rule (named after the
  target's `sectionName` when it has one) attached to a Gateway `fastwaf-offline` in the route's namespace. A missing
  GatewayClass gets the controller name of `--gateway-kind`.
- Routes count as accepted by every Gateway they name; listeners are still chosen by `sectionName`, `port`,
  `hostname` and `allowedRoutes`. Without `Namespace` documents a namespace has only the
  `kubernetes.io/metadata.name` label.
- `apiSpecRef`, `ruleSetRefs` and `virtualPatchRefs` read the objects of the input; a missing one fails as in the cluster
  (`RefNotFound`). A `FastWafInstallation` in the input applies over `--config`.
- Nothing is delivered: `fastwaf.franshub.io/Programmed` stays `False` with reason `Pending`.

Names are checked as the API server would check them, because the input never went through one: `metadata.name`
and the names in `targetRefs`, `parentRefs` and listener and rule names must be DNS-1123 subdomains, namespaces
DNS-1123 labels. A file of a kind the command reads that breaks this is an input error (exit code 2). Text output
writes control characters from the input as escapes (`\n`, `\u{1b}`).

## fastwaf compile

```sh
fastwaf compile --policy policy.yaml --spec orders.yaml [--snapshot-out ./snapshot] [--json]
```

Prints per policy the conditions the controller would write to `status.ancestors[]` (`Accepted`,
`fastwaf.franshub.io/ResolvedRefs`, `fastwaf.franshub.io/Programmed`, `VirtualPatchPacks` when packs apply, and
`GatewayFailMode` when a kgateway `GatewayExtension` in the input sends the policy's traffic to the data plane
fail-open), the imported OpenAPI sources, `status.warnings`, and every diagnostic of the policy (the status shows only
the first error and a count), a warning per fail-open `GatewayExtension` in the input, then the number of bindings and glue objects
and the snapshot digest. `--json` prints one document with the full `status` of each policy, the diagnostics, the
notes, the binding table, the glue object names and `failOpenExtensions`.
`--snapshot-out` writes the snapshot the data plane would receive; `fastwaf dataplane --snapshot-dir` loads it.

Exit code 0 when every policy is accepted with resolved references, 1 when one is not (invalid settings, a missing
reference, a conflict), 2 for an input error (unreadable file, YAML that is not a Kubernetes object).

## fastwaf test

```sh
fastwaf test --policy policy.yaml --spec orders.yaml --requests session.har [--route shop/orders] [--json]
```

Compiles the policies as `compile` does, then runs every entry of a HAR 1.2 file (the browser developer tools'
"Save all as HAR", or a proxy export) through the compiled policy: the request is parsed by the engine exactly as the
data plane parses an ext_proc request (path normalization, query, cookies, JSON, form and multipart bodies), on the
binding the data plane would look up for the route.

| Flag | Meaning |
|---|---|
| `--requests` | the HAR file: method, URL, headers (HTTP/2 pseudo-headers are left out, `:authority` is the host) and `postData` (`text`, or `params` form-encoded) of every entry |
| `--route` | the route the requests arrive on, in the audit log's binding format: `[httproute/\|grpcroute/]<ns>/<name>[/rule/<n>]`. Default: the first target of the first policy; a Gateway target gets a probe HTTPRoute `fastwaf-probe`. A route with no binding takes the unmapped action, as in the data plane |
| `--client-ip` | client address of every request (default `198.51.100.7`) |
| `--baseline` | policies to compare with, as `--policy`; repeatable. Prints only the requests that one side refuses and the other does not. A request that monitor mode would refuse counts as refused |
| `--json` | one JSON document: `requests[]` with `index`, `method`, `url`, `requestId`, `action`, `wouldBe`, `status`, `reason`, `score`, `threshold`, `rules`, `scored`, `operationId`, `binding`, `policy`, and a `summary` per action |

The request id is the entry's `x-request-id` when it passes the data plane's checks, otherwise a new one, as on the
ext_proc path. Exit code 0 when every entry was evaluated, 1 when a policy has errors (the entries are still
evaluated with what applies) or when `--policy` refuses a request that `--baseline` passes, 2 for an input error.

## fastwaf tune

```sh
fastwaf tune [FILE]... [--policy NS/NAME] [--min-clients 3] [--since-hours N] [-o text|yaml|json] \
  [--kubeconfig PATH] [--context NAME] [--fastwaf-namespace fastwaf-system]
```

Proposes [exclusions](../operations/tuning-exclusions.md) from the requests that signature rules refused, or would have
refused in monitor mode. Without files it reads the logs of all data-plane and gateway proxy pods, which needs `get` on
`pods/log`; with files (`-` is standard input) it reads audit lines from them. It changes nothing. Exit code 1 when no
log can be read, 2 for an input error.

## fastwaf conformance

```sh
fastwaf conformance --policy policy.yaml --spec orders.yaml --out ./conformance [--route shop/orders]
                    [--host api.example.com] [--positive-status 200] [--rule-id-base 1000000]
                    [--dest-addr 127.0.0.1] [--port 80] [--protocol http]
go-ftw run --cloud --config ./conformance/ftw.yaml -d ./conformance/tests
```

Generates, for every operation of the OpenAPI specs of the effective policy on the route, one valid request and
requests that each break one rule of the spec: an undefined method, a missing required parameter, a parameter of the
wrong type (or not in its `enum`), an undefined query parameter, a JSON body without a required property (or malformed
JSON), an undeclared content type, a missing required body, missing credentials. Values come from the schema: `enum`
and `const`, formats, bounds, lengths and patterns. A schema that needs a string longer than 4096 characters or an
array of more than 16 items, or whose sample would visit more than 10,000 schema nodes, gets no sample and its
candidates are listed as `skipped:`.

Each candidate is evaluated offline through the policy. A positive test is written when the policy lets the request
through and expects `--positive-status` from your backend; a negative test is written when the policy blocks it and
expects the status the policy answers. Candidates the policy does not decide that way are listed as `skipped:` (for
example an undefined query parameter in `enforce-known` mode, which only `strict` blocks), so the files describe what
this policy enforces.

`--out` receives `tests/<rule_id>.yaml`, one go-ftw file per operation (`rule_id` counts up from `--rule-id-base`,
`test_id` per test), and `ftw.yaml` with a `testoverride` for the target. Run go-ftw in cloud mode (`--cloud`), which
checks status codes only and needs no access to the WAF log. Set `--positive-status` to what your backend answers for
the generated requests. Existing files are replaced, never written through: a symbolic link at a file's place is
replaced by the file, and `--out` or `--out/tests` being a symbolic link is an input error.

## fastwaf glue

```sh
fastwaf glue --policy policy.yaml [--policy shop/orders-api] --gateway-kind traefik
```

Prints, as YAML documents, the gateway objects the controller would write for the policies (Envoy Gateway
`EnvoyExtensionPolicy` and `ClientTrafficPolicy`, kgateway `GatewayExtension` and `TrafficPolicy`, Istio
`EnvoyFilter`, Traefik `Middleware`, `ReferenceGrant`s), then the manual steps as comments: the `ExtensionRef` filter
to add to each HTTPRoute rule in Traefik's default `manual` attachment mode, and the problems that keep
`Programmed` false (for example a user `ClientTrafficPolicy` whose buffer is too small), and every kgateway
`GatewayExtension` in the input that sends traffic to the data plane fail-open (`# GatewayFailOpen ...`). A
`--policy` value of the form `<namespace>/<name>` that is not an existing path selects the policy whose glue is
printed; other values are input files.

Exit code 0, 1 when a policy has errors, 2 for an input error or an unknown policy name.

## fastwaf migrate ingress-nginx

```sh
fastwaf migrate ingress-nginx --file ingresses.yaml [--file ...] [--configmap ingress-nginx/ingress-nginx-controller]
                              [--route-name ingress|ingress-host] [--ingress-class nginx]
                              [--out policies.yaml] [--route-policies route-policies.yaml]
                              [--report report.json] [--no-check]
fastwaf migrate ingress-nginx --from-cluster [--kubeconfig PATH] [--context NAME] [--namespace NS]
```

Reads Ingress objects and the ingress-nginx controller ConfigMap from files (multi-document YAML, `List` objects
allowed) or, with `--from-cluster`, from the cluster of the kubeconfig (read-only: list Ingresses, get the
ConfigMap), and writes one `FastWafPolicy` per Ingress that has ModSecurity on. A report of every item that was not
translated goes to stderr (and as JSON to `--report`). The generated policies are compiled with the controller's
checks unless `--no-check`. `--route-policies` also writes authentication and cookie affinity as `FastWafRoutePolicy`
objects for FastWAF's own gateway. See [Migrating from ingress-nginx](../operations/migrate-ingress-nginx.md) for the
translation tables.

The policy has the Ingress's namespace and name and targets HTTPRoutes by name, so the routes must exist (for example
converted with ingress2gateway). `--route-name ingress` (default) assumes one HTTPRoute with the Ingress's name;
`--route-name ingress-host` assumes one per host, named `<ingress>-<host>` with dots replaced by dashes (`*` becomes
`wildcard`, an Ingress without host gives `<ingress>-all-hosts`). Check the names against your routes before applying.

With files and no `--configmap`, the ConfigMap that carries a ModSecurity key is used; with `--from-cluster` the
default is `ingress-nginx/ingress-nginx-controller`. Exit code 0, 1 when a generated policy fails the checks, 2 for an
input error.

## fastwaf migrate config-maps

```sh
fastwaf migrate config-maps --file manifests.yaml [--file ...] [--namespace NS] [--default-packs] [--out objects.yaml]
```

Rewrites manifests that kept OpenAPI documents, rule sets, CVE rule packs, CA certificates and public keys in ConfigMaps:

- a ConfigMap that a policy references becomes `FastWafApiSpec` or `FastWafRuleSet` objects, and the policy refers to
  them (`apiSpecRef`, `ruleSetRefs`, `virtualPatchRefs`); ReferenceGrants get the new kinds;
- CA certificates and public keys move into the policy (`caCertificates`, `signature.publicKey`);
- rule files (`apiVersion: rules.fastwaf.franshub.io/v1`) become `FastWafRuleSet` objects in `--namespace`.
  `--default-packs` labels the CVE rule packs among them so that they apply to every policy.

The input must hold the policies together with the ConfigMaps they use. Other documents pass through unchanged. What
could not be converted is reported on stderr. Exit code 0, 1 when something was not converted, 2 for an input error.

## fastwaf migrate v1beta1

```sh
fastwaf migrate v1beta1 --file manifests/ [--file ...] [--out manifests-v1beta1.yaml]
```

Rewrites FastWAF objects of 0.4 (`v1alpha1`) into the current format. The input is a file or directory with manifests, or
the output of `kubectl get -o yaml`; fields that the API server sets are left out, and other documents pass through unchanged.

- Values take their current spelling (`enforce-known` becomes `EnforceKnown`, `clientIP` becomes `ClientIP`), and numbers of
  seconds or milliseconds become durations such as `10m`.
- Fields that moved are moved: `shadow: true` becomes `mode: Shadow`, `stage` becomes `action`, `violationScores` and
  `violationActions` become `violations`, and the token settings of rate limits become `callerIdentity.jwt.issuers`.
- An exclusion without a name gets one; the report says which.
- A meaning that changes is reported: an issuer that only identified the callers of a rate limit and that
  [`accessControl`](../guides/access-control.md) accepts from now on, and paths that exempt more than before.

Then every object is checked against the schema of the current CustomResourceDefinitions. What needs your decision is reported on
stderr with its path, for example a path such as `/checkout*`, a rule that allows without a condition, or a token issuer without
audiences. Stop every controller of 0.4 before you replace the objects, see
[From 0.4 to 0.5](../operations/upgrades.md#from-04-to-05). Comments of the YAML files are not kept. Exit code 0, 1 when something needs your attention, 2 for an input error.

## fastwaf check-config

```sh
fastwaf check-config --role controller|dataplane [--config PATH] [--no-files] [--print]
```

Reads the configuration file (`--config`, `FASTWAF_CONFIG`, else the role's default path) and the environment the
role reads, and runs the checks the role runs at start-up, without binding a port or contacting the API server:

- controller: unknown keys, consistency (leader election timing, `glueNamespaces`, namespaces, `maxTenantBodyBytes`),
  `POD_NAME` and `POD_NAMESPACE`, `FASTWAF_WATCH_NAMESPACES`, `FASTWAF_LOG_FORMAT`, and the snapshot client TLS files;
- data plane: unknown keys and value ranges, `FASTWAF_LOG_FORMAT`, the snapshot source (`snapshot.dir` with
  `source: dir`; `POD_NAME`, `POD_UID`, the `tls.snapshot` files and the client identities of the internal listener
  with `source: sink`).

`--no-files` skips what exists only inside the pod: the files and directories the configuration names (TLS files,
the controller's spec root) and the downward-API variables `POD_NAME`, `POD_NAMESPACE` and `POD_UID`. Use it to check
a rendered configuration away from the pod, for example the ConfigMaps from `helm template`. `--print` prints the
effective configuration as JSON. Exit code 0 when the role would start, 2 when it would refuse to; warnings (a
missing spec root or snapshot directory) do not change the exit code.

## fastwaf explain

```sh
fastwaf explain '<audit line>' [--json]
kubectl -n fastwaf-system logs -l app.kubernetes.io/component=dataplane --tail=-1 --prefix \
  | grep '"requestId":"k3vq7m2h5xw4n6p7r2t5y7z3ab"' | fastwaf explain
fastwaf explain --file audit.log [--json]
```

Explains one [audit](audit-log.md) decision event: the line as the data plane writes it, the `fields` object alone, or
either behind a log prefix such as `kubectl logs --prefix`. With `--file` or standard input, the first line that holds
a `fastwaf.decision` event is used. The explanation names the decision in plain language, the pipeline step that
decided (`decidedBy`), each finding with its card from the [rule catalog](rule-catalog.md) (title, paranoia level,
typical false positives, tuning advice), the field and the match evidence, and, for each finding that counted, a scoped
exclusion as `FastWafPolicy` YAML (rule id, operation or path, field) with a comment placeholder. Nothing is applied:
review the YAML and change the policy through your usual process. `--json` prints one document, the same as the MCP
tool [`explain`](../operations/mcp.md#explain). The audit line holds no request values, so neither does the
explanation. Exit code 0, 2 when the input holds no decision event.

## fastwaf watch

```sh
fastwaf watch [--action allow,tag,log,block] [--host HOST] [--path PREFIX] [--route TEXT] [--client IP] \
  [--country CODE,...] [--request-id ID] [-o text|json] [--kubeconfig PATH] [--context NAME] [--fastwaf-namespace fastwaf-system]
```

Prints one line per request from every data-plane and gateway proxy pod until it is interrupted, see
[Watch traffic live](../operations/watch.md). Pods that start later are added. `-o json` prints one object per request
with the pod's name. Colors are off when the output is not a terminal or `NO_COLOR` is set. Exit code 0 when
interrupted, 1 when the pods cannot be listed or none runs.

## fastwaf apis

```sh
fastwaf apis [--route TEXT] [--undocumented] [--open] [-o table|json|openapi] [--add FILE]... [--offline] \
  [--kubeconfig PATH] [--context NAME] [--fastwaf-namespace fastwaf-system]
```

Lists the endpoints that policies with `apiDiscovery` recorded in all data-plane and gateway proxy pods, see
[API discovery](../guides/api-discovery.md). `-o openapi` writes a draft of an OpenAPI 3.1 document for one route.
`--add` also counts an earlier `-o json` output, and with `--offline` only such files are read. Exit code 1 when no pod
can be read or the document cannot be made.

## fastwaf scripts

```sh
fastwaf scripts [--policy TEXT] [--unlisted] [-o table|json|yaml] [--add FILE]... [--offline] \
  [--kubeconfig PATH] [--context NAME] [--fastwaf-namespace fastwaf-system]
```

Lists the scripts that the pages of policies with `pageScripts` carried, from all data-plane and gateway proxy pods, see
[Scripts on payment pages](../guides/page-scripts.md). `--unlisted` shows only those that the policy does not list, and
`-o yaml` writes entries for them, for one policy. `--add` and `--offline` work as for `fastwaf apis`. Exit code 1 when no
pod can be read or there is nothing to draft.

## fastwaf mcp

```sh
fastwaf mcp [--kubeconfig PATH] [--context NAME] [--fastwaf-namespace fastwaf-system]
fastwaf mcp --transport http [--listen 127.0.0.1:8790] [--token-file PATH] [--allowed-host NAME]
```

Runs the read-only MCP server for AI agents: six tools that list policies and their status, show the effective
settings of a route, explain rules and audit lines, validate policy YAML and test a request offline. Cluster tools use
your kubeconfig and its RBAC and never write. The HTTP transport needs a bearer token (`FASTWAF_MCP_TOKEN` or
`--token-file`) and listens on loopback by default. See [MCP server](../operations/mcp.md). Exit code 0 after a clean
shutdown, 1 on a runtime error, 2 for a configuration error (for example the HTTP transport without a token).

## fastwaf snapshot inspect

```sh
fastwaf snapshot inspect ./snapshot [--objects] [--json]
fastwaf snapshot inspect ./snapshot/objects/<digest>.json
```

Prints the manifest's canonical JSON and, per object, its digest, kind and size, and verifies the manifest digest and
limits, each object's sha256 and size against the manifest, and finally builds the snapshot with the data plane's
builder. `--objects` adds each object's canonical JSON, only for objects that pass their checks; `--json` prints one
document. Object files and the manifest must be regular files (a symbolic link fails the check). A single object file
is checked against the digest in its name. Exit code 0 when every check passes, 1 otherwise.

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
| `contentTypes` | media ranges (`type/subtype`, `type/*`, `type/*+suffix`) allowed for request bodies in addition to the built-in list, as an operator protecting the product sets them in `bodyLimits.allowedContentTypes`. The gate uses the built-in list plus these for the file's requests, both for the packs and for the CRS baseline; at most 17 extra ranges (32 in all, 15 are built in) |
| `crsExpected` | CRS rules that are known false positives on this product's legitimate traffic, each with a one-line `reason`. A request the CRS baseline blocks only through these rules is reported as an expected CRS false positive and does not fail the gate; a block where any other rule scores, or a block for another reason (protocol, content type), still fails. Ids must be rules of the embedded CRS; entries no request needed are listed in the summary |

A short summary goes to stdout. Exit code 0 when every check passes, 1 when one fails, 2 for an input error
(unreadable or malformed samples, variants or corpora, invalid flags).

## Exit codes

0 success, 1 runtime failure (for `rules gate`: a check failed), 2 configuration or input error.
