# Changelog

All notable changes to FastWAF are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the project follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html). The `FastWafPolicy` API is
`v1alpha1` and may change between minor versions until it is promoted.

## [Unreleased]

First public release, planned as 0.1.0.

### Added

- Event detail in the audit event (contract §15.12): `decidedBy` and a compact per-step `trace`; per-finding
  `severity`, `aboveBlockingParanoia` and `match` metadata (target, operator, the rule's own phrase, libinjection
  fingerprint, XSS context and blacklist entry, match position, which transforms changed the value) on at most eight
  findings; `hardContext` for static rules, body, header and parser limits, protocol checks, parser errors, virtual
  patches and the failure mode besides rate limits; the safe request context `request.headers` (a normalised allowlist,
  withheld when an injection rule matched in it), `headerNames`, `cookieNames`, `bodyNames`, `sizes`; `ruleSets`; an
  8 KiB cap with `detailTruncated`. Computed only for recorded events. `fastwaf-libinjection` gains
  `detect_xss_reason` and `detect_sqli_span`. The audit field `hard` is renamed `hardContext`.
- Local rate limits are enforced (FW-R28): `rateLimits` with the keys `clientIP` (the resolved client address; IPv6 by
  /64 prefix), `route` (the binding) and `clientIPAndRoute` are checked at step 3, after protocol checks and header
  limits and before route matching and signatures, and answer 429 with `Retry-After` (`rate_limited`); monitor and
  shadow mode log them as `wouldBe: block`. Each data-plane pod counts on its own in a bounded key table (65,536 keys
  per limit). The audit event gains `hardContext` (kind `rateLimit`: limit, window, burst, key, observed count,
  `Retry-After`, scope `pod`); `fastwaf_rate_limited_total` gains a `binding` label, with the new
  `fastwaf_rate_limit_keys` and `fastwaf_rate_limit_evictions_total`. The controller warns
  (`policy.rateLimitIgnored`) when `identity` or `distributed` cannot apply. Before this, `rateLimits` was accepted
  but not enforced.
- Mutual TLS between the gateway and the data plane (FW-R93): the data plane serves ports 9002 and 8081 over TLS and
  verifies gateway client certificates against a gateway CA (`tls.gateway.*`, `clientAuth: required|optional`), with
  certificates from cert-manager or Helm, reload without restart, handshake metrics, and glue for Envoy Gateway,
  kgateway, Istio and Traefik. Gateways that cannot present a client certificate are reported as a warning.
- Correct client address behind proxies: the gateway's peer by default, and `clientIp` settings (trusted proxies,
  trusted hops, `X-Forwarded-For`, `Forwarded`, a custom header, PROXY protocol) per gateway; the audit field
  `request.clientIpSource`, the metrics `fastwaf_client_ip_source_total` and `fastwaf_client_ip_shared_peer_total`,
  and a controller warning and condition (`ClientIP`, `ProxyHeadersIgnored`) for bindings that share one peer address.
- Data-plane autoscaling on saturation instead of CPU: the data plane exports a saturation ratio
  (`fastwaf_busy_seconds_total{pool}` over `fastwaf_cpus`: runtime workers and large-body evaluations, per CPU of the
  pod) and an admission delay (`fastwaf_admission_delay_seconds`, sampled by a probe: the wait a request arriving now
  would have before its evaluation starts, which also shows overload on one-CPU pods, where nothing queues for an
  evaluation slot), plus `fastwaf_runtime_workers` and `process_cpu_seconds_total`. The chart's
  `dataplane.autoscaling.mode` selects `cpu` (HorizontalPodAutoscaler on CPU), `keda` (a KEDA `ScaledObject` on the
  saturation ratio, target 0.7, counted up to twice while the admission delay p95 is above 10 ms, from Prometheus,
  with fallback and optional WAF-time, request-rate and CPU triggers) or `prometheusAdapter` (HorizontalPodAutoscaler
  on a `Pods` metric, adapter rule in the sizing guide);
  scale-up is fast and scale-down slow by default (`dataplane.autoscaling.behavior`).
- Enterprise remote specification sources: `openapi.sources[].url`, `git` and `oci` now have typed schemas, and the
  controller exposes them to source plugins with refresh scheduling (interval with jitter, reconcile when a source is
  due), backoff after failures, the last good document kept while an origin fails (dropped on `RefNotPermitted`), a
  per-namespace document cache, recovery of the model from data-plane pods after a restart, new
  `status.openapi[]` fields (`fetchedAt`, `revision`, `verifiedBy`, `nextRefreshAt`, `lastError`), the warning
  `policy.sourceStale`, the metric `fastwaf_controller_source_fetch_duration_seconds` and per-kind results in
  `fastwaf_controller_source_fetch_total`. Controller settings `sources.remote.*`; with `edition: enterprise` the
  chart grants `get` on the Secrets listed in `sources.remote.credentialSecrets` (Role
  `fastwaf-controller-sources`). The fetchers ship in the Enterprise image.
- Per-class actions for OpenAPI violations, `openapi.violationActions` (`block`, `log`, `ignore`; Enterprise feature
  `openapi.violationActions`): carried in the policy IR (omitted when empty, so existing policy digests do not
  change) and enforced by the data plane; the API server rejects unknown classes.
- Per-call authorization on the internal listener by identity: each method is declared for one identity, and a call
  passes only when the client chain verifies against that identity's own CA and the certificate carries its exact SAN.
  A second, optional identity for the Enterprise console (`tls.snapshot.console.caFile`, `tls.snapshot.console.san`)
  with start-up checks on the CA files, and the metric `fastwaf_peer_rpc_total{method, identity, result}`.
- Extension points for plugins on the data plane: exporters see every decision, logged or not, may receive the audit
  event serialised once for stdout and exporters alike, and flush on shutdown; plugin services on the internal
  listener with declared method identities; a read-only snapshot view; `plugins.<id>` settings in the data-plane
  configuration.
- FastWAF controller and data plane: one Kubernetes object, `FastWafPolicy`, attaches to a Gateway or an HTTPRoute;
  the controller compiles policies into snapshots, pushes them to every data-plane pod over mutual TLS and writes the
  gateway configuration that makes the gateway call FastWAF. The data plane needs no Kubernetes API access and no egress.
- Gateway support: Envoy Gateway, kgateway, Istio and Traefik, with Gateway API v1.7 and Gateway API ExternalAuth.
- Positive security model from Swagger 2.0, OpenAPI 3.0 and 3.1 documents: unknown endpoints, wrong types and
  malformed bodies are caught, in `monitor`, `enforce-known` or `strict` mode.
- OWASP Core Rule Set v4.31.0 signatures translated to a native rule format, paranoia levels 1 to 4, anomaly scoring,
  type-aware scanning and an SQL injection and XSS detector.
- CVE rule packs for protected products (Strapi, Spring, Next.js, WordPress, Drupal and GitLab), delivered by the
  Helm chart apart from the binary, on by default in `block`, with per-policy and per-installation switches
  (`virtualPatchDefaults`, `virtualPatchRefs`, `cvePacks.*`).
- Limits for body, headers, JSON and multipart input; local rate limiting; static rules and virtual patches;
  `failClosed` and `failOpen` per route.
- Observability: Prometheus metrics, JSON audit log with a request id that also appears in the block response,
  OpenTelemetry, a Grafana dashboard and go-ftw markers for the CRS regression tests.
- Helm chart with a values schema, internal certificates through cert-manager or Helm, NetworkPolicy, a restricted
  Pod Security profile and optional ServiceMonitor and PrometheusRule objects.
- Multi-arch (amd64, arm64) distroless, non-root container image `franshub/fastwaf` on Docker Hub and
  `ghcr.io/frans-hub-io/fastwaf` on GitHub Container Registry; static Linux binaries.
- Signed releases: keyless cosign signatures for images, the Helm chart (an OCI artifact) and the rule pack, SPDX and
  CycloneDX SBOMs, build provenance attestations and a signed checksum file. See
  [Releases and verification](docs/operations/releases.md).
- CVE rule packs can be released on their own (`rules-v*` tags): a signed archive and an OCI artifact
  `ghcr.io/frans-hub-io/fastwaf-rules`. `cvePacks.source: external` lets the chart use a ConfigMap filled from such a
  release, so a newer pack needs no FastWAF upgrade.
- Rule catalog `rules/catalog.json`: one card per rule of the CRS rule set, the built-in rules and the CVE packs,
  and per OpenAPI violation class and hard rule, with the rule's metadata and pattern, links to its FastWAF and
  upstream CRS source, translation notes, pack advisories and plain-language text (what it detects, why it matters,
  typical false positives, how to tune, with `FastWafPolicy` snippets). It is generated by `fastwaf-crs catalog`,
  embedded as `fastwaf_rules::catalog` and shipped in the rule pack release. See
  [Rule catalog](docs/reference/rule-catalog.md).
- CVE pack rules can be scoped to routes: `scope` with `methods` and `paths` (`PathPrefix`, `Exact` or
  `RegularExpression` on the normalized path) is checked on the request head before the rule's operator, and a
  request outside the scope skips the rule. A scope only narrows where a rule runs.
- `FastWafPolicy` settings `bodyLimits.allowedContentTypes` (the media ranges a request body may have when no OpenAPI
  operation declares them) and `limits.json.caseVariantKeys` (`ignore`, `score` or `reject` for JSON objects with keys
  that differ only in case).
- Offline commands that need no cluster and run the controller's and the data plane's own code:
  `fastwaf compile` (the status the controller would write, every diagnostic, an optional snapshot directory),
  `fastwaf test --requests file.har` (the decision, reason, rule ids and request id of every HAR entry),
  `fastwaf conformance` (per-endpoint positive and negative go-ftw tests from a policy's OpenAPI specs, checked
  against the policy before they are written) and `fastwaf glue` (the gateway objects and the manual steps, such as
  Traefik `ExtensionRef` filters). Missing Gateways and routes are stood in by minimal objects, with a note.
- `fastwaf migrate ingress-nginx` translates the ModSecurity annotations and controller ConfigMap keys of
  ingress-nginx (rule engine, CRS switch, rule removal by id, range and tag, target exclusions, simple path
  exclusions, paranoia levels, the inbound threshold, body limits) into one `FastWafPolicy` per Ingress, from files or
  a cluster, and reports everything it did not translate. See
  [Migrating from ingress-nginx](docs/operations/migrate-ingress-nginx.md).
- `fastwaf snapshot inspect` prints a snapshot's manifest and objects and verifies every digest and size;
  `fastwaf check-config --role controller|dataplane` runs a role's start-up checks of configuration and environment
  without starting it.
- The Grafana dashboard has a "Find request" row: a logs panel on an optional Loki data source that finds the audit
  events of a request id. The observability guide has Loki and Elasticsearch queries by request id.
- The controller reports kgateway `GatewayExtension`s it did not write that send traffic to the data plane
  fail-open: `failOpen: true` in front of `failClosed` policies, or no `failOpen` at all (kgateway's default is
  `true`), so requests pass uninspected while the data plane is unreachable or a pod has no snapshot. Affected
  policies get the condition `fastwaf.franshub.io/GatewayFailMode=False` (reason `GatewayFailOpen`) and a
  `glue.userExtensionFailOpen` warning; the extension and the policies get a `Warning` Event; the new metric
  `fastwaf_controller_fail_open_extensions` counts them. The controller reads these objects only where it already
  may read gateway configuration (no RBAC change). `fastwaf glue` and `fastwaf compile` report such extensions
  found in their input.
- The controller leader writes a non-secret entitlement summary to ConfigMap `fastwaf-entitlements` in its namespace
  (key `summary.json`: edition, license state, expiry, granted features, freeze, controller version and the
  merge-code version), rewritten only when it changes. Community writes `edition: community`. The controller Role
  gains `update` on that one name. See [Console](docs/operations/console.md#the-entitlement-summary).
- `fastwaf_controller::merge::MERGE_CODE_VERSION` names the behaviour of chain building, merge and lowering; a golden
  test over a fixed corpus fails until it is incremented when effective policies change.
- Edition binaries can add subcommands and `check-config` roles to the `fastwaf` parser (`Wiring::commands`,
  `Wiring::check_config_roles`, `cli::main_with_args`); the Community command line is unchanged.
- Helm chart: Enterprise console templates behind `console.enabled` (off by default, `edition: enterprise` only):
  Deployment and Service in the console's own namespace, read-only RBAC, NetworkPolicies including 9444 access for
  the console identity, a migration hook Job, a trial database, an HTTPRoute with its `FastWafPolicy`, the console CA,
  and the event engine choice (`console.database.events.engine: postgres|greptimedb`). Secrets are referenced by name
  only.

### Changed

- The chart enables data-plane autoscaling by default (`dataplane.autoscaling.enabled: true`, mode `cpu`, 2 to 10
  replicas); `dataplane.replicas` applies only with autoscaling off. `targetCPUUtilizationPercentage` accepts values
  above 100, since it is relative to the CPU request.
- The request budget (`timeouts.requestCpuBudget`) counts the CPU time of the request's own evaluation (per-thread
  CPU clock) instead of wall time, so concurrent requests sharing a CPU quota no longer fail each other with
  `budget_exceeded`. A separate wall-clock ceiling (`evaluation.wallCeilingMillis`, default 1 s) remains as a safety
  net. The data plane runs at most one evaluation per available CPU (cgroup v2 quota aware,
  `evaluation.maxConcurrent`) and queues the rest (`maxQueued`, `queueTimeoutMillis`); a full queue or a timed-out
  wait gives the new failure-mode reason `overloaded`. New metrics `fastwaf_eval_slots`, `fastwaf_eval_in_flight`,
  `fastwaf_eval_queued`, `fastwaf_eval_queue_wait_seconds` and `fastwaf_eval_rejected_total`; `fastwaf_shed_total`
  counts shed requests.
- CVE rule packs apply to every policy and to the baseline policy by default; a Gateway policy can enforce a pack so
  routes cannot turn it off (`virtualPatchOverrides.enforcedPacks`).
- Rule set 4.31.0-fw.4: chained CRS rules run on the linear-time engines (new `allOf` operator), and hitting the
  backtracking limit no longer fails the request.
- Request body handling is stricter and more predictable: multipart file parts, bodies without a structured parser,
  XML encodings and `DOCTYPE`, duplicate cookies, path parameters with static rules and JSON keys that differ only in
  case.
- The controller checks references and pins on every pass, re-applies the gateway configuration it owns, and keeps the
  last good rules and license state across restarts and failed updates; internal trust and certificate handling were
  tightened.
- Faster request inspection with identical decisions: a cheaper pre-check for injection payloads, shared work between
  transformations, merged prefilters for short values and fewer buffer copies.
- Faster request inspection with identical decisions, about a fifth less engine time on a 64 KiB JSON body with the
  CRS: the binaries use the mimalloc allocator (the static musl build no longer runs on musl's allocator) and are
  built with fat LTO and one codegen unit; JSON duplicate-key checks no longer allocate per key; transformations
  that cannot change a short value are settled from its bytes without running; repeated values reuse the outcome of
  the built-in SQL injection and XSS detectors.
- With `watchNamespaces`, the controller gets gateway configuration write rights only in the namespaces it writes to
  (`glueNamespaces`); in its own namespace it may change only the ConfigMaps and ReferenceGrants it owns. Generated
  objects carry an installation id label, and cleanup removes only objects with the controller's own id.
- Route-level policies raise a shared Gateway's buffer only up to a ceiling set by the Gateway owner
  (`overrides.bodyLimits.maxBodyBytes` of the Gateway policy, else `maxTenantBodyBytes`, default 4 MiB).
- `file` spec sources are read per namespace: `<fileRoot>/<policy namespace>/...`, plus directories listed in
  `sources.fileSourcesSharedDirs`.
- A data-plane pod without a snapshot (just started, or restarted with one replica) no longer answers 503 on every
  route. The new default `snapshot.noSnapshotAction: gateway` fails ext_proc and ext_authz calls with gRPC
  `UNAVAILABLE`, so the gateway applies each route's own fail mode as it does for an unreachable data plane:
  `failOpen` routes stay available, `failClosed` routes get the gateway's error (Envoy: 500 for ext_proc,
  `status_on_error` for ext_authz). Forward-auth answers 503 as before (Traefik has no fail-open). Each such request
  is still counted and audited under its request id (`failure_mode="gateway"`, audit note `failureMode.gateway`).
  Set `noSnapshotAction: failClosed` to keep the previous behaviour. The chart's schema accepts `gateway`; a
  configuration that sets it is refused by older binaries.
- A request whose evaluation is still running when the per-message deadline passes gets `overloaded` (also in
  `fastwaf_shed_total` and `fastwaf_eval_rejected_total{cause="deadline"}`) instead of `budget_exceeded`, unless the
  policy's CPU budget is longer than the deadline. The deadline also covers the wait for an evaluation slot and for
  CPU under the pod's limit, which is overload, not an expensive request.
- `fastwaf check-config --no-files` also skips the pod's downward-API variables (`POD_NAME`, `POD_NAMESPACE`,
  `POD_UID`) and the controller's spec root, so it checks a rendered configuration away from the pod as documented.
- The chart's PrometheusRule has a `FastWafShedding` alert (`metrics.prometheusRule.sheddingFor`, default 5 minutes).

### Rule updates

CVE rule packs 2026.12.0, on by default. Every pack covers a product whose legitimate traffic is in the rule gate:
Strapi, Spring, Next.js, WordPress, Drupal and GitLab.

- `strapi` (new): `strapi-0001`, `strapi-0002` (CVE-2026-27886), block.
- `nextjs` (new): `nextjs-0001` (CVE-2025-55182, React Server Components), block; `nextjs-0002` (CVE-2026-75604,
  `/_next/data/` routes), block; `nextjs-0003` (CVE-2026-75604, any route), count.
- `spring` (new): `spring-0001`, `spring-0002` (CVE-2026-47884, `XsltView`), count.
- `wordpress` (new): `wordpress-0001` (CVE-2026-87902), `wordpress-0002` (CVE-2026-63030 with CVE-2026-60137),
  `wordpress-0003` (CVE-2026-63030), block.
- `drupal` (new): `drupal-0001`, `drupal-0002` (CVE-2026-9082), `drupal-0003` (CVE-2026-132165, also blocks a fresh
  install behind the gateway until the rule is turned off), block.
- `gitlab` (new): `gitlab-0001` (CVE-2026-85706), block.

[Unreleased]: https://github.com/frans-hub-io/fastwaf/commits/main
