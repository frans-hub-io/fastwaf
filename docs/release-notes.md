# Release notes

## 0.6.0

Published as `docker.io/franshub/fastwaf:0.6.0` and `ghcr.io/frans-hub-io/fastwaf:0.6.0` for `linux/amd64` and `linux/arm64`;
Helm chart `fastwaf` 0.6.0. Everything below is part of Community, except where it says Enterprise.

- **CVE rules update themselves, in Community too.** FastWAF checks a signed feed every six hours and installs new CVE rule packs. A
  new rule counts for 24 hours before it blocks. The requests carry nothing about you or the cluster, and
  `feed.enabled: false` turns it off. The built-in packs are still installed at once and work without a connection. See
  [Rule feed](operations/rule-feed.md) and [Upgrades](operations/upgrades.md#from-05-to-06).
- **More CVE packs.** New packs for GeoServer, Atlassian Data Center products, Magento Open Source and Adobe Commerce, Liferay,
  LiteLLM, Apache Struts 2 and the Vite dev server, and new rules for Strapi, Next.js, WordPress and Drupal, all for vulnerabilities that are exploited in the
  wild. They are on by default; `nextjs-0005` and `litellm-0002` only log. See
  [Shipped packs](concepts/cve-packs.md#shipped-packs).

## 0.5.1

Published as `docker.io/franshub/fastwaf:0.5.1` and `ghcr.io/frans-hub-io/fastwaf:0.5.1` for `linux/amd64` and `linux/arm64`;
Helm chart `fastwaf` 0.5.1. Everything below is part of Community, except where it says Enterprise.

A security and stability release after a review of the whole product by its authors. Upgrade soon.

- **More of each request is inspected.** An exclusion for one field leaves every other field inspected. Bodies without a
  `Content-Type`, or with an unusual one, are read to their end. Paths that differ from the OpenAPI document only in spelling
  are validated like the documented one. See [Pipeline](concepts/pipeline.md) and [Positive model](concepts/positive-model.md).
- **Time is bounded everywhere.** Every scan of a request or a response ends at its budget, and the budget grows with large
  bodies, so that ordinary ones still pass.
- **Memory is shared fairly.** In FastWAF's own gateway one client holds at most its share of a proxy, over HTTP/1.1, HTTP/2 and
  HTTP/3, also with responses that it does not read. See [Limits](gateway/operations/limits.md).
- **A safer upgrade from 0.4.** The new controller waits until every object is converted and says which ones are left.
- **Enterprise console.** Limits for what each pod sends, masked client addresses in every text, shorter sessions, and a sign-in
  that many started ones cannot hold up.

The [changelog](https://github.com/frans-hub-io/fastwaf/blob/main/CHANGELOG.md) lists every change.

### Upgrading from 0.5.0

No object changes. Some requests that passed before can be refused now:

- **Files as the whole body without a declared type**, most of all in `Strict`. Text inside a file (archive, document, image, font,
  program) is inspected to its end now. In `EnforceKnown` what is found only there is recorded with the keyword
  `undeclaredFile` and does not refuse the request, except for a virtual patch that blocks; in `Strict` it counts.
  Text at the start of a file and text in it that reads as a form field count in every mode, so a few files, mostly programs, can
  be refused in `EnforceKnown` too. List the
  type in `bodyLimits.allowedContentTypes`, or use `Strict` where no route takes files. Other data without a declared type
  is inspected to its end in every mode, and can be refused. See
  [Binary uploads](concepts/pipeline.md#binary-uploads). Files in forms are not affected, except for the next point.
- **Files in a form without a plain `filename`** (only `filename*`, or an empty name), in every mode. Such a part is
  inspected as a field, now to its end. Send `filename` too, as browsers do.
- **gRPC types on an `HTTPRoute`** add a score of 3 unless they are listed.
- **Very large bodies of text**, compressed ones most of all, when their inspection takes longer than the
  [budget or the message deadline](concepts/pipeline.md#budgets). The audit log says
  `budget_exceeded`. Raise `timeouts.requestCpuBudget`, and `timeouts.messageTimeout` so that 75 % of it leaves room.
- **Spellings of documented paths** that do not match the specification, and in `Strict` bodies that the operation does not declare.

If your clients send unusual requests, look at the audit log in `Monitor` mode first. Also check these settings:

- A proxy of FastWAF's own gateway behind a load balancer or a CDN needs `http.clientAddress` in its listener policy, otherwise all
  clients share one part of the memory.
- On Traefik, a middleware that sets `X-Host`, `X-Script-Name`, `X-Original-URL` or a header like it must run after FastWAF. See
  [Request headers](concepts/request-id.md).

From 0.4, follow [From 0.4 to 0.5](operations/upgrades.md#from-04-to-05).

## 0.5.0

Published as `docker.io/franshub/fastwaf:0.5.0` and `ghcr.io/frans-hub-io/fastwaf:0.5.0` for `linux/amd64` and `linux/arm64`;
Helm chart `fastwaf` 0.5.0. Everything below is part of Community.

- **A stable format, `v1beta1`.** Every object spells values, durations and paths in one way. From now on a minor version only
  adds fields. `fastwaf migrate v1beta1` converts the manifests of 0.4 and reports what needs a decision.
- **FastWAF's own gateway is no longer a preview.** See [Gateway](gateway/index.md).
- **Country and network rules for every protocol.** The gateway refuses or logs TCP, TLS, MQTT and UDP clients by country and
  autonomous system, before the TLS handshake. See
  [FastWafListenerPolicy](gateway/reference/listenerpolicy.md#rules-on-the-country-and-network).
- **Key sets by address.** Community reads the keys of a token issuer from its `jwks.url`. See
  [Access to own data](guides/access-control.md#who-the-caller-is).

The [changelog](https://github.com/frans-hub-io/fastwaf/blob/main/CHANGELOG.md) lists every change.

### Upgrading from 0.4.0

The objects must be converted before the upgrade. Follow [From 0.4 to 0.5](operations/upgrades.md#from-04-to-05).

## 0.4.0

Published as `docker.io/franshub/fastwaf:0.4.0` and `ghcr.io/frans-hub-io/fastwaf:0.4.0` for `linux/amd64` and `linux/arm64`;
Helm chart `fastwaf` 0.4.0. Everything below is part of Community, except where it says Enterprise.

- **Access to own data.** A caller reaches only the objects, tenants and operations that its token names, and can ask for a
  limited number of different objects. See [Access to own data](guides/access-control.md).
- **Tuning.** `fastwaf tune` proposes exclusions from refused requests, and `fastwaf test --baseline` shows what a new policy
  would decide differently on recorded ones. See [Tuning](operations/tuning-exclusions.md).
- **Webhooks.** Endpoints that take only requests signed by their sender, in time and once. See
  [Signed webhooks](guides/webhooks.md).
- **Payment pages.** A list of the scripts such pages may carry, with an alert or a refusal for any other. See
  [Scripts on payment pages](guides/page-scripts.md).
- **AI traffic.** MCP checks for protocol version 2026-07-28, tools only for callers with certain claims, and token budgets
  for LLM APIs; in Enterprise one budget over all pods. See [MCP and LLM traffic](guides/ai-traffic.md).
- **Moving from ingress-nginx.** FastWAF's own gateway has external and basic authentication and session affinity, and
  `fastwaf migrate ingress-nginx` converts their annotations. See
  [FastWafRoutePolicy](gateway/reference/routepolicy.md).
- **Console (Enterprise).** The page *Discovery* with recorded endpoints and page scripts, and a country filter for live
  traffic. See [Console](operations/console.md#access-scope-and-limits).

The [changelog](https://github.com/frans-hub-io/fastwaf/blob/main/CHANGELOG.md) lists every change.

### Upgrading from 0.3.0

```sh
helm upgrade fastwaf oci://ghcr.io/frans-hub-io/charts/fastwaf --version 0.4.0 -n fastwaf-system --reset-then-reuse-values
```

Policies of 0.3.0 stay valid, and the new protections are off until a policy turns them on.

## 0.3.0

Published as `docker.io/franshub/fastwaf:0.3.0` and `ghcr.io/frans-hub-io/fastwaf:0.3.0` for `linux/amd64` and `linux/arm64`;
Helm chart `fastwaf` 0.3.0. Everything below is part of Community.

- **Live traffic.** `fastwaf watch` shows requests as they are decided, allowed ones included. See
  [Watch traffic live](operations/watch.md).
- **Bots.** Rules for tools, crawlers and programs that pretend to be browsers, with a browser challenge that needs no
  other service. See [Bot protection](guides/bot-protection.md).
- **Logins.** Limits on failed logins per client, account and endpoint. See [Login protection](guides/login-protection.md).
- **Who the client is.** Rules on its [country and network](guides/geo.md), and on FastWAF's own gateway on its
  [TLS fingerprint](guides/tls-fingerprint.md) (JA4).
- **Uploaded files** go to ClamAV or an ICAP service before the request goes on. See
  [Scan uploaded files](guides/file-scan.md).
- **Browser security.** CSRF protection without tokens, and HSTS, CSP and similar headers. See
  [Browser security](guides/browser-security.md).
- **API discovery.** `fastwaf apis` lists the endpoints seen in traffic, shows undocumented ones and drafts an OpenAPI
  document. See [API discovery](guides/api-discovery.md).
- **Memory per client.** One client can hold at most a quarter of the memory budget of a proxy of FastWAF's own gateway.

The [changelog](https://github.com/frans-hub-io/fastwaf/blob/main/CHANGELOG.md) lists every change.

### Upgrading from 0.2.0

```sh
helm upgrade fastwaf oci://ghcr.io/frans-hub-io/charts/fastwaf --version 0.3.0 -n fastwaf-system --reset-then-reuse-values
```

Policies of 0.2.0 stay valid, and the new protections are off until a policy turns them on. If a load balancer or CDN
stands in front of FastWAF's own gateway, read [Upgrades](operations/upgrades.md#from-02-to-03) first.

## 0.2.0

Published as `docker.io/franshub/fastwaf:0.2.0` and `ghcr.io/frans-hub-io/fastwaf:0.2.0` for `linux/amd64` and `linux/arm64`;
Helm chart `fastwaf` 0.2.0.

- **Every inspection feature is free.** Response validation and data-loss prevention, GraphQL, gRPC, WebSocket, MCP and
  LLM traffic, IP reputation, adaptive layer-7 protection and rate limits per user or API key are part of Community.
  Enterprise adds management, scale and compliance, see [Editions](editions.md).
- **FastWAF's own gateway (preview)** serves the Gateway API without another gateway: HTTP, HTTPS, HTTP/3, gRPC, TCP,
  TLS and MQTT, with authentication, caching, compression and CORS. See [Gateway](gateway/index.md).
- **Configuration is Kubernetes objects.** `FastWafApiSpec`, `FastWafRuleSet` and `FastWafInstallation` replace
  ConfigMaps and most Helm values. See [Configuration objects](reference/configuration-objects.md).
- **Istio and Envoy Gateway.** Istio policies can target an `HTTPRoute`, a `GRPCRoute` or one named rule; gRPC streams
  are inspected message by message.
- **Console (Enterprise)** shows several clusters, prepares policy changes for approval by a second person and prints
  compliance reports. New in Enterprise as well: SIEM export, shared rate limits over all pods and a signed rule feed.
- **Limits per namespace and Gateway** keep one team from using up what all of them share.

The [changelog](https://github.com/frans-hub-io/fastwaf/blob/main/CHANGELOG.md) lists every change.

### Upgrading from 0.1.4

Policies that name ConfigMaps must be converted first, see
[Configuration in ConfigMaps](operations/upgrades.md#configuration-in-configmaps). Then:

```sh
helm upgrade fastwaf oci://ghcr.io/frans-hub-io/charts/fastwaf --version 0.2.0 -n fastwaf-system --reset-then-reuse-values
```

`--reset-then-reuse-values` keeps your values and takes the defaults of the new chart for the settings it adds.
0.2.0 refuses values that no longer exist, see [Upgrades](operations/upgrades.md#chart-and-image).

## 0.1.4

Published as `docker.io/franshub/fastwaf:0.1.4` and `ghcr.io/frans-hub-io/fastwaf:0.1.4` for `linux/amd64` and `linux/arm64`;
Helm chart `fastwaf` 0.1.4.

- **MCP results match their schemas.** `explain_rule` for OpenAPI and hard rules, `validate_policy` for a policy that
  fails the schema check, and `explain` for an audit line without `decidedBy` returned `null` where the tool's
  `outputSchema` declared an object, so MCP clients built on the official SDKs rejected them. Every tool result is now
  tested against its schema.
- **Release tarballs** hold only `fastwaf`, `LICENSE` and `NOTICE`, with fixed modes; extracting one no longer changes
  the permissions of the target directory.
- **Documentation.** The `fastwaf explain` example reads the audit log of every data-plane pod, the home page and
  table headers render correctly, and the exclusion example in Tuning lists every rule id the audit log reports.

### Upgrading from 0.1.3

```sh
helm upgrade fastwaf oci://ghcr.io/frans-hub-io/charts/fastwaf --version 0.1.4 -n fastwaf-system --reuse-values
```

## 0.1.3

Published as `docker.io/franshub/fastwaf:0.1.3` and `ghcr.io/frans-hub-io/fastwaf:0.1.3` for `linux/amd64` and `linux/arm64`;
Helm chart `fastwaf` 0.1.3.

- **MCP server for AI agents.** `fastwaf mcp` serves read-only tools to AI coding agents such as GitHub Copilot or Cursor
  over stdio or Streamable HTTP: list policies, show the effective settings of a route, explain a rule, validate a
  policy offline and test a request against the engine without sending it. Cluster tools use your kubeconfig and RBAC.
  See [MCP server for AI agents](operations/mcp.md).
- **`fastwaf explain`.** Explains an audit log line: the decision, the step that decided, each finding with its rule
  card and evidence, and a scoped exclusion to review.
- **Getting started.** Works as written on a fresh cluster: Envoy Gateway is installed without its bundled Gateway API
  CRDs, the first policy creates its backend, clusters without a LoadBalancer use a port-forward, and the audit log is
  read from every data-plane pod.
- **`fastwaf test`** names the most specific contributing policy and leaves excluded findings out of the scored rules.
- **Release artifacts.** Binary tarballs contain `NOTICE`; source SBOMs name the component `fastwaf`.

### Upgrading from 0.1.2

```sh
helm upgrade fastwaf oci://ghcr.io/frans-hub-io/charts/fastwaf --version 0.1.3 -n fastwaf-system --reuse-values
```

## 0.1.2

Published as `docker.io/franshub/fastwaf:0.1.2` and `ghcr.io/frans-hub-io/fastwaf:0.1.2` for `linux/amd64` and `linux/arm64`;
Helm chart `fastwaf` 0.1.2.

A fix release for NDJSON bodies, OpenAPI request bodies and the Helm chart, from running 0.1.1 against FastProof's
OpenAPI document and against browser traffic.

- **NDJSON bodies.** `application/x-ndjson`, `application/ndjson` and `application/jsonl` are inspected line by line as
  JSON documents, with pointers such as `/0/message`, instead of as one string. An ANSI escape in a log line no longer
  raises rule 920540, and ordinary Elastic APM RUM payloads no longer raise rules 932235 or 942190. The three types are
  allowed by default, so an NDJSON body no longer scores `body.contentTypeNotAllowed`. A line over 1 MiB is a
  `limit_exceeded`; a line that is not JSON is the finding `ndjson.invalidLine`.
- **OpenAPI.** `propertyNames` is enforced in request body schemas; when `oneOf` or `anyOf` fails, the violations of the
  closest failing branch follow it, each with its field pointer.
- **Exclusions.** A `*` segment in a body pointer matches any array index (`/body/*/error/message`), which also covers
  the lines of an NDJSON body.
- **Helm chart.** Alerts for a policy that is not programmed, high data-plane memory and, in Enterprise, an expiring
  license (`metrics.prometheusRule`); the console's trial PostgreSQL runs under its own ServiceAccount
  (`console.database.trial.serviceAccount.*`); with `tls.internal.mode: helm` the console collector works on the first
  install. See [Observability](operations/observability.md).
- **Tests.** The kind gateway matrix retries its network downloads, so a transient runner failure does not fail an entry.

### Upgrading from 0.1.1

```sh
helm upgrade fastwaf oci://ghcr.io/frans-hub-io/charts/fastwaf --version 0.1.2 -n fastwaf-system --reuse-values
```

The chart ships the updated `FastWafPolicy` CRD (only a description changed); apply it with the chart as usual. Before
you upgrade, check three things.

- **NDJSON is judged per value.** A request that 0.1.1 blocked because a rule matched the whole body as text is allowed
  now. A value that a rule reads as an attack on its own is blocked now, exactly as in an `application/json` body with
  the same content. For example, rule 931120 scores 5 on a URL value that ends in `?`, such as the `context.http.url`
  of an APM RUM span (`POST /intake/v2/rum/events`). If your traffic has it, add the narrow exclusion in
  [Tuning false positives](operations/tuning-exclusions.md#known-false-positives-of-the-default-profile); do not lower
  the threshold. In the lab corpus of browser traffic this changed the verdict of 17 of 1.04 million requests, all APM
  RUM posts: 14 allowed that 0.1.1 blocked, 3 blocked that 0.1.1 allowed.
- **Binary bodies are not scanned.** A body that matches a declared `*/*` or `application/octet-stream` entry with the
  schema `type: string, format: binary` is opaque whatever `Content-Type` the client sends: it is no longer parsed as
  JSON, form or multipart and validated against the string schema, and its bytes are not scanned by signatures. This
  fixes uploads of JSON or other structured files to a binary endpoint being refused. The trade-off is that nothing looks
  at those bytes: a JSON, XML or script payload sent to such an endpoint is not detected, and anything that later reads
  the stored file as structured data sees content FastWAF did not inspect. Declare `format: binary` only on endpoints
  that store or forward bytes, set `x-fastwaf-max-body` on them, and keep a narrower entry for endpoints that also accept
  structured input. See [Opaque binary bodies](concepts/positive-model.md#opaque-binary-bodies).
- **A policy list of content types replaces the built-in one.** If your policy sets `bodyLimits.allowedContentTypes`
  and accepts NDJSON, add the NDJSON types to it. The built-in list has 15 ranges now; `fastwaf gate` corpus files may add
  17 more.

## 0.1.1

Published as `docker.io/franshub/fastwaf:0.1.1` and `ghcr.io/frans-hub-io/fastwaf:0.1.1` for `linux/amd64` and `linux/arm64`;
Helm chart `fastwaf` 0.1.1.

The same code as 0.1.0, released again because the 0.1.0 release pipeline did not sign the Helm chart and stopped
before the GitHub release. Install 0.1.1; the 0.1.0 images on Docker Hub and GHCR stay as they are.

- **Release workflow.** The chart job logs Docker into GHCR, so cosign can push the chart signature. See
  [Releases and verification](operations/releases.md).

## 0.1.0

The first release of FastWAF, a web application firewall for the Kubernetes Gateway API.

Highlights:

- **Gateways.** Envoy Gateway, kgateway, Istio and Traefik, plus Gateway API v1.7 `ExternalAuth`; the controller writes
  the gateway configuration that makes the gateway call the data plane, with mutual TLS between them. See
  [Gateways](gateways/index.md). `GRPCRoute` targets on Envoy Gateway and route-level targets on Istio are not
  supported yet.
- **Detection.** OWASP Core Rule Set v4.31.0 signatures translated to a native rule format, paranoia levels 1 to 4,
  anomaly scoring, and a native SQL injection and XSS detector. See
  [Signatures and paranoia levels](concepts/signatures.md) and [Scoring](concepts/scoring.md).
- **Positive model.** Swagger 2.0, OpenAPI 3.0 and 3.1 specifications in `monitor`, `enforce-known` or `strict` mode;
  sources are ConfigMap, inline and `file` in Community, and `url`, `git` and `oci` in Enterprise. See
  [Positive model from OpenAPI](concepts/positive-model.md) and [OpenAPI extensions](reference/openapi-extensions.md).
- **CVE rule packs.** Packs for Strapi, Spring, Next.js, WordPress, Drupal and GitLab, delivered by the chart apart from
  the binary and on by default. See [CVE rule packs](concepts/cve-packs.md).
- **Rate limits.** Local rate limits per client address, route or both: 429 with `Retry-After`, counted per data-plane
  pod.
- **Migration.** `fastwaf migrate ingress-nginx` translates ModSecurity annotations and ConfigMap keys into
  `FastWafPolicy` objects and reports what it did not translate. See
  [Migrating from ingress-nginx](operations/migrate-ingress-nginx.md).
- **Operations.** One Helm chart with a values schema, cert-manager or Helm certificates, NetworkPolicy, a restricted
  Pod Security profile, data-plane autoscaling, Prometheus metrics, a JSON audit log with a request id that also appears
  in the block response, a Grafana dashboard, and OTLP traces and logs. See
  [Observability](operations/observability.md) and [Sizing and limits](operations/sizing.md).
- **Console (Enterprise).** A read-only management console for one cluster behind `console.enabled`. See
  [Console](operations/console.md). Not in 0.1: multi-cluster overview, change approval, SIEM export and compliance
  evidence.
- **Licensing.** Community is Apache-2.0. Enterprise is activated by an offline signed license file, verified locally by
  the controller only, with no phone-home; an expired license freezes Enterprise settings and never weakens
  protection. See [Editions](editions.md).
- **Signed releases.** Keyless cosign signatures for images, the Helm chart and the rule pack, SPDX and CycloneDX SBOMs,
  build provenance and a signed checksum file. Multi-arch (amd64, arm64) distroless, non-root images.

Not inspected in 0.1: gRPC message bodies, WebSocket frames after the handshake, response bodies, layer 3 and 4 DDoS,
bots. See [What FastWAF does not inspect](concepts/limits.md).

On the waf-comparison-project legitimate corpus the default profile still blocks more than the 1 % target; the numbers,
method and known false positives are in [False positives on browser traffic](benchmarks/false-positives.md).

Known issue: when one Helm upgrade rolls the console and the data plane together, the new collector does not open a
session to a data-plane pod that is already draining, so the console records one gap per old pod and misses the
decisions counted during its drain window. Traffic and enforcement are not affected. Upgrading the data plane on its
own drains cleanly.

### Upgrading

See [Upgrades](operations/upgrades.md). The `FastWafPolicy` API is `v1alpha1` and may change between minor versions
until it is promoted. The full list of changes is in
[CHANGELOG.md](https://github.com/frans-hub-io/fastwaf/blob/main/CHANGELOG.md).
