# Changelog

All notable changes to FastWAF are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the project follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html). The API of the objects is
`v1beta1`: a minor version may add fields; a change that needs new manifests comes with a new API version and a converter.

## [Unreleased]

## [0.6.0] - 2027-01-02

CVE rules update themselves from a signed feed, in Community too. See
[Upgrading from 0.5](docs/operations/upgrades.md#from-05-to-06).

### Added

- The rule feed is part of Community and on by default: a CronJob runs `fastwaf feed sync` every six hours and installs the signed
  CVE rule packs of `ghcr.io/frans-hub-io/fastwaf-feed:stable`. A new rule counts for 24 hours before it blocks. The requests name
  neither the user nor the cluster. `feed.enabled: false` turns it off. See [Rule feed](docs/operations/rule-feed.md).
- `fastwaf feed sync` and `fastwaf feed verify` in the Community binary.
- `feed.enabled: auto`, the new default: on while the built-in packs are installed.
- The metrics `fastwaf_controller_feed_last_success_timestamp_seconds` and `fastwaf_controller_feed_problems`, and the alert
  `FastWafRuleFeedStale`.
- The state of the feed has `notes`: what a check left alone on purpose, such as a rule set of your own with the name of a pack.
- CVE packs for GeoServer, Atlassian Data Center products, Magento Open Source and Adobe Commerce, Liferay, LiteLLM, Apache
  Struts 2 and the Vite dev server, on by default like the others. New rules in the packs for Strapi, Next.js, WordPress and Drupal. All of them are for
  vulnerabilities that are exploited in the wild. See [Shipped packs](docs/concepts/cve-packs.md#shipped-packs).

### Changed

- TLS uses rustls 0.23.49. As before, TLS 1.3 connections prefer the hybrid post-quantum key exchange X25519MLKEM768; the classical
  choice after it is now P-384 before X25519.
- The feed works with `cvePacks.source: builtin`. The controller installs the built-in packs, the feed takes over those of which it
  has the same or a newer version, and the controller takes a pack back when an image brings a newer one.
- CVE packs from the feed need no license. IP reputation still needs `feeds.ipReputation`; without it the packs are updated and the
  list is reported as a problem.
- `feed.schedule` is empty by default: every six hours, at a time made from the release name and namespace, instead of every hour.
- `feed.publicKey` is empty by default: the key of the FransHub feed.
- A check that could not use the feed is recorded in the state, and its Job completes. Jobs fail only when the configuration or the
  API server cannot be read.
- With `networkPolicy.feedEgress` empty, the feed client may reach port 443 on public addresses.
- The controller no longer overwrites a built-in pack that changed since it was read.
- Rules of the feed go on from counting to blocking also when a check finds no usable feed.
- The controller logs once which rule sets of the feed still have counting rules after the feed or the pack was turned off.
- The names of Secrets in the chart values are checked against the schema and quoted in the manifests.
- `drupal-0003` names SA-CORE-2026-019 too.

## [0.5.1] - 2027-01-01

A security and stability release: more of each request is inspected, and time and memory are bounded for every client. Some
requests that passed before can be refused now; see [Upgrading from 0.5.0](docs/release-notes.md#upgrading-from-050).

### Changed

- In `EnforceKnown`, a declared path with a method that is not declared is recorded in the audit log with score 0, except for
  `HEAD` and CORS preflights. The request still passes; `Strict` refuses it.
- `application/x-amz-json-1.0` and `application/x-amz-json-1.1` are in the built-in list of allowed body types.
- With the built-in list of allowed body types, the gRPC types are accepted on a `GRPCRoute` and where `protocols.grpc`
  reads the messages. On an `HTTPRoute` they get `body.contentTypeNotAllowed` (score 3) like other types without a parser.
  To accept them there, list the types in `bodyLimits.allowedContentTypes`.
- The message for a rule whose pattern has look-around or back-references says that it needs `engine: backtrack`.
- A detector plugin can implement `inspect_field_until` to end a long scan when the request is out of time. The default runs
  `inspect_field`.
- `maxMemoryPercentPerSource` now covers all that one client of the HTTP and HTTPS listeners makes a proxy hold: its
  connections, the streams and bodies of its requests, and responses it has not read, over HTTP/1.1, HTTP/2 and HTTP/3. It
  also applies to HTTP/2 and HTTP/3 streams, which it did not reach before. A client over its share gets 503, and its
  new connections are closed (`admission`). Behind a load balancer or a CDN, set `http.clientAddress` in the listener
  policy, or 100 for no limit.
- An idle HTTP/2 connection reserves about 100 KiB instead of 1.1 MiB; the receive window is reserved while request bodies
  arrive.
- While less than 15 % of a proxy's memory budget is left, a response of which the client takes nothing ends after a third
  of `writeStallTimeout`. Clients that read slowly keep their responses.
- A compressed response that the WAF inspects with `bodyMode: Streamed` is decompressed in small steps, as fast as the
  client reads, and the memory for that is part of the budget. Without room for it the client gets 503.
- What the WAF keeps of a request body with `bodyLimits.bodyMode: Streamed` until the body ends is part of the budget and of the
  client's share. Without room for it the client gets 503.
- Envoy Gateway, kgateway and Istio with `responseInspection.bodyMode: Streamed`: a part of a response that decompresses
  to more than 4 MiB is treated like one over `responseInspection.maxRatio`. A part of 64 KiB may
  so expand 64 times.
- `X-Original-URL`, `X-Original-URI`, `X-Original-Method`, `X-Original-Host`, `X-Rewrite-URL`, `X-HTTP-Host-Override`,
  `X-Host`, `X-Script-Name`, `Script-Name` and `Path-Info` of a client no longer reach the backend, unless a trusted proxy
  is in front. Their spellings with `_` are always removed. On Traefik the middleware removes `X-Original-URL`,
  `X-Original-URI`, `X-Rewrite-URL`, `X-Host`, `X-Script-Name`, `Script-Name` and `Path-Info` from every request. The
  gateway of FastWAF refuses a request trailer with one of these names with 400.
- `X-Envoy-Auth-Partial-Body` counts only from a gateway that calls FastWAF with the Gateway API `ExternalAuth` filter.
  From Traefik it has no meaning.
- The cookies of an OpenID Connect login go to no backend, also not from the other rules and listeners of its hostname.
- A rule accepts a session only for its own `sessionDuration` since the login, also one that another rule with the same
  provider and client began. Sessions from before the upgrade keep working at the rule where they began; at a rule with a
  shorter `sessionDuration` they can need a new login.
- An upgrade ends all Pods of the old controller at once instead of one after another, and a new controller works only when
  no old one leads. It leaves the cluster without a controller for some seconds; the data plane keeps its rules and serves traffic.
- In a chain of policies, a route policy that names its own object for a pack in `enforcedPacks` no longer replaces the pack:
  the reference of the policy above or the installed pack stays, and the status shows a warning. Rules of an enforced pack
  are also kept when another pack has a rule with the same id.
- The message of a `FastWafRuleSet` names the rules that use `engine: backtrack`.
- The rule feed is signed only after the packs passed the same checks as in a release.
- Enterprise console: a session ends after 8 hours (was 12), set with `console.session.absoluteHours`; the idle time is
  `console.session.idleMinutes`. Groups are read at sign-in, so this is also how long a person removed from a group keeps
  its role.
- Enterprise console: to approve a change, a person must have signed in within the last 60 minutes
  (`console.changes.approvalLoginMinutes`, `0` turns this off). The page offers a new sign-in.
- Enterprise console: only people who may propose or approve changes in the namespace comment on them, up to 200 comments
  for each change.

### Fixed

- An exclusion with `fields` removes exactly these fields from the rules it names. The same rule still inspects every other
  field of the request, in all phases, in messages of WebSocket and gRPC streams, and for findings about invalid escapes
  and NDJSON lines. Policies with such exclusions can report more findings than before: look at `excludedBy` in the audit log.
- All text of a body without a parser of its own, or without a `Content-Type`, is inspected, also between control bytes and
  invalid UTF-8. A body that is one JSON document is inspected field by field whatever its type, also in UTF-16 and UTF-32.
  Of a Protocol Buffers message each string is inspected on its own, like the values of a JSON object. A body that looks
  like binary data is inspected to its end as well, in parts: form fields, strings of JSON, and runs of text too long for
  chance. Form fields are decoded whatever the type. When the body is one whole file of a known format and its type is not
  listed, what is found only in the text inside the file is recorded with score 0 and the keyword `undeclaredFile` in
  `EnforceKnown`, and counts in `Strict`, which can refuse such files now: list their type in
  `bodyLimits.allowedContentTypes`, and only the text at their start is inspected. Form fields with a plain name and virtual
  patches act inside a file in every mode. A part of a form without a plain `filename` is a field and counts as a whole. See
  [Binary uploads](docs/concepts/pipeline.md#binary-uploads).
- `application/x-amz-json-*` is parsed as JSON; a body of this type that is not valid JSON is refused with 400.
- A cookie whose name differs only in case from a cookie of the OpenAPI specification is inspected like every other cookie.
- In `EnforceKnown`, a request whose path is that of an OpenAPI operation except for letter case, one `/` at the end, `;`
  parameters or a suffix such as `.json` is validated as this operation. The audit log records it with the keyword `loosePath`.
  A request of this kind that does not match the specification is refused now. See
  [Positive model](docs/concepts/positive-model.md#paths-written-in-another-way).
- In `Strict`, a body on an operation that declares none is refused. In `EnforceKnown` it is recorded with score 0, or refused
  when `openapi.violations.undefinedParameter` has the action `Block`.
- `type: integer` no longer accepts a number with an exponent that is too large for a 64-bit floating-point number (`1e400`).
- The cost of inspecting a field grows linearly with its length in every case: the SQL and XSS detectors read each byte a
  bounded number of times, with the same results as before, and the names of fields below a long JSON key are built in
  bounded memory.
- `timeouts.requestCpuBudget` is looked at inside long scans too: the SQL and XSS detectors, regular expressions, phrase
  searches, patterns of an OpenAPI schema and of static rules, JSON and XML, and the names of fields. An evaluation ends
  within a few milliseconds after its budget. Each full 64 KiB of a body adds a fifth of the budget, so that large bodies
  of ordinary content still pass. Of a compressed body, at most four times the received bytes count.
- The checks of a response body end at the budget and at the message deadline as well: patterns of
  `responseInspection.dlp`, error details, page scripts, and patterns of the documented responses. A buffered body is
  checked in windows, and what lies across two of them is found and masked whole. See [Response
  inspection](docs/guides/response-inspection.md#time).
- Every evaluation ends at the message deadline: of heads, bodies of any size, compressed or not, trailers, and messages. The
  request is then decided and audited before the gateway stops waiting, as `budget_exceeded` when it used the CPU budget
  and as `overloaded` when it was delayed. Work that can be long does not hold up other requests, and an evaluation whose
  request the gateway dropped ends soon after. On Traefik and `ExternalAuth` the deadline (75 % of
  `timeouts.messageTimeout`) now applies too, from the moment the body has arrived.
- A rule on `engine: backtrack` stops at the request budget. A search that is too large for it (length of the field times
  size of the pattern) gives `budget_exceeded` and the failure mode of the policy, and the audit log names the rule in
  `hardContext.rule`.
- Responses that one client does not read no longer slow down those of other clients that come over the same HTTP/2
  connection of a backend.
- The text of a request body is freed as soon as the WAF has decided, not when the response has ended.
- `x_fastwaf_*` headers of a client are removed like `x-fastwaf-*` on Envoy Gateway, kgateway, Istio and Traefik.
- `ExternalAuth`: the start page `/` is checked instead of refused, and a body that the gateway marks as cut is treated as
  over the limit.
- Upgrade from 0.4: the controller waits before it elects a leader until every object is converted. The Pod stays not ready
  without restarts, and the reason with the names of the objects is in the log and in an Event of the Pod. Readiness covers
  the policy part and the gateway part. The CVE rule packs that FastWAF installed itself are replaced by the controller, once
  no controller of 0.4 leads.
- Upgrade from 0.4: objects whose field names did not change are recognised by values and missing fields too.
- Checking a `FastWafRuleSet` keeps nothing compiled in memory. Compiled rule sets and API models of policies share 128 MiB,
  divided fairly between namespaces, and unused ones are dropped after ten minutes. The import cache is divided the same way.
- Enterprise console: what the console reads from one data-plane pod is bounded in size and in rate. A pod that goes over a
  limit loses its own connection for five minutes; the console and the other pods are not affected. Key names beyond 64 MiB
  for one pod are counted under `(overflow)`. New metrics:
  `fastwaf_console_ingest_over_limit_total`, `fastwaf_console_ingest_slowed_total`, `fastwaf_console_ingest_keys_left_out_total`.
- Enterprise: when the controller starts and a read of the Kubernetes API fails, accepted Enterprise settings stay in force
  until it can be read, and the log says why.
- Enterprise console and SIEM export: where client addresses are masked, they are also masked inside hosts, paths and other
  texts of an event (IPv4 also right beside letters), in the report to a hub, and in the store with
  `console.events.clientIp: truncated`. Masking a long text takes a bounded time.
- Enterprise console: the difference of a proposed change names everything that differs, also items with similar names and a
  changed order; what the console cannot judge counts as weakening, also an item whose name is used a second time in the
  same policy or in another one.
- Enterprise console: a started sign-in is kept in the browser and no longer in the console, so many of them no longer stop
  the sign-ins of others. New setting `listen.trustedProxies` in `console.config`: the proxies whose `X-Forwarded-For` names
  the client, for the audit log and for the order in which sign-ins are finished.
- Enterprise shared rate limits and token budgets: answers of the counter server are limited in size, and impossible values
  count as an outage, in which each pod counts on its own. Tokens that the server refused to count are sent again.
- Enterprise SIEM export: characters that end a line, start a terminal sequence or change the direction of text are escaped
  in every text of an event.

### Documentation

- Authentication for one path of a route: which spellings of a path the rule matches, and when to protect the whole route.
- How to choose `maxMemoryPercentPerSource` and the number of proxies.
- What a logout ends, rate limits for routes with passwords, a limit for the whole request, which request headers a
  backend may trust, and that `socketBufferBytes` of a listener policy does not apply to HTTP backends.
- Upgrade guide from 0.4 to 0.5: stop the old controller first, what the new one waits for, and why there is no way back to 0.4.
- What a route policy can still do under `overrides`, with an admission policy that closes it.
- How to give the controller write access only to the gateways in use.

## [0.5.0] - 2026-12-28

The objects of FastWAF get a stable format, `v1beta1`. Manifests of 0.4 must be converted with `fastwaf migrate v1beta1`; objects in `v1alpha1` can
be read but no longer written. See
[Upgrades](docs/operations/upgrades.md#from-04-to-05).

### Added

- `fastwaf migrate v1beta1` rewrites manifests of 0.4 into the new format and reports what needs a decision.
- FastWAF's own gateway: `limits.sourceRules` of a `FastWafListenerPolicy` refuses or logs connections and UDP sessions by the
  country and the network of the client, before the TLS handshake and for every protocol. See
  [FastWafListenerPolicy](docs/gateway/reference/listenerpolicy.md#rules-on-the-country-and-network).

### Changed

- FastWAF's own gateway is no longer a preview. Its objects follow the same rules for changes as the others.
- All values of a fixed set are spelled in one way: `EnforceKnown`, `FailClosed`, `Block`, `Log`, `ClientIP`, `JWTClaim`.
- `mode: Shadow` replaces `shadow: true`.
- Durations are written as `10m` or `500ms` in every object; fields with `Seconds` or `Ms` in the name are renamed.
- What a rule does is always called `action`. It replaces `stage` in `virtualPatches`, `FastWafRuleSet`, `cvePacks` and
  `feed`, and `mode` in `ddosProtection`. The action that refuses a request is always `Block`.
- `openapi.violations` holds the score and the action of a violation class; it replaces `violationScores` and
  `violationActions`.
- Tokens are described once per issuer in `callerIdentity.jwt.issuers`, with an audience for each; rate limits name only the
  `claim`.
- Paths are written in one way everywhere: exact, with `{name}` for one segment, or with `/*` at the end.
- Every exclusion has a name, and lists with names are merged by name on a server-side apply.
- A rule in `staticRules` that allows or tags needs a condition. `payloadCapture.enabled` and the `action` of a
  `dlp` rule must be set.
- Renamed: `webhooks.endpoints[].secret` to `mountedSecret`, `protocols.websocket` to `webSocket`, `clientIp` of
  `FastWafInstallation` to `clientAddress`, and `subject` of `FastWafConsoleAccess` has a `kind` and a `name`.

### Fixed

- `callerIdentity.jwt.issuers[].jwks.url` works in the Community edition, as the documentation says. The controller connects
  to public addresses and to those in `sources.remote.allowedCIDRs`.
- The status of a `FastWafInstallation` says that its settings are in force only after they were applied.
- Objects that the controller cannot read are named in its log; before, only its readiness showed that something was wrong.
- A rule that cannot be read makes only its own `FastWafRuleSet` invalid.
- Enterprise console: policies with the settings added in 0.4 (country rules, login protection, webhooks and others) no
  longer look refused, and their routes are shown.

### Performance

- The country and the network of recent client addresses are kept in memory instead of being looked up for every request.

## [0.4.0] - 2026-12-27

### Added

- `callerIdentity` and `accessControl` in a policy: a caller reaches only the objects, tenants and operations that its
  verified token names, and may ask for a limited number of different objects. See
  [Access to own data](docs/guides/access-control.md).
- `fastwaf tune` proposes exclusions from the requests that signature rules refused, and `fastwaf test --baseline`
  prints what a new policy refuses or passes differently. See [Tuning](docs/operations/tuning-exclusions.md).
- MCP: the headers of protocol version 2026-07-28 must match the body, `minProtocolVersion` refuses older versions, and
  `toolRules` gives tools only to callers with certain claims. See [MCP and LLM traffic](docs/guides/ai-traffic.md).
- LLM: `tokenBudgets` limits the tokens of a user, an API key or an address in a period; with `distributed: true`
  (Enterprise) over all pods. See [Token budgets](docs/guides/ai-traffic.md#token-budgets).
- FastWAF's own gateway: `FastWafRoutePolicy` has authentication by your own service (`external`), by user name and
  password (`basic`), and `sessionAffinity` with a cookie. `fastwaf migrate ingress-nginx --route-policies` writes them
  from the annotations of ingress-nginx. See [FastWafRoutePolicy](docs/gateway/reference/routepolicy.md).
- `webhooks` in a policy: endpoints that take only requests signed by their sender (GitHub, Shopify, Slack, Stripe, Standard
  Webhooks or any HMAC), in time and once. See [Signed webhooks](docs/guides/webhooks.md).
- `pageScripts` in a policy: a list of the scripts that pages such as the checkout may carry, with an alert or a refusal for
  any other, and `fastwaf scripts`, which lists what the pages carried and drafts the list. See
  [Scripts on payment pages](docs/guides/page-scripts.md).
- `fastwaf watch --country` shows only clients of the given countries.
- Enterprise console: the page *Discovery* with recorded endpoints and page scripts, and a country filter in *Live traffic*.
  See [Console](docs/operations/console.md#access-scope-and-limits).
- `{name}` stands for one path segment in `exclusions[].paths`.

### Changed

- Static `deny` rules and other rules on paths compare more forms of a path with `;` parameters.

## [0.3.0] - 2026-12-27

### Added

- `fastwaf watch` prints requests as they are decided, allowed ones included, from every data-plane and gateway proxy pod,
  with filters by decision, route, host, path, client and request id. FastWAF's own gateway also shows the status of each
  answer, requests it refuses before the inspection, TCP, TLS and UDP connections, and MQTT operations. See
  [Watch traffic live](docs/operations/watch.md).
- `geo` in a policy: rules on the country and the network (autonomous system) of the client, with address databases that
  you mount through the chart values `geo.*`. The audit log and `fastwaf watch` show the country and network of clients.
  See [Country and network rules](docs/guides/geo.md).
- `tlsFingerprint` in a policy: rules on the JA4 fingerprint of the TLS client, on FastWAF's own gateway. The audit log and
  `fastwaf watch -o json` show the fingerprint. See [TLS fingerprint rules](docs/guides/tls-fingerprint.md).
- `loginProtection` in a policy: limits on failed logins per client, per account and per login endpoint. See
  [Login protection](docs/guides/login-protection.md).
- `botProtection` in a policy: ordered rules for tools, crawlers and programs that pretend to be browsers, with a browser
  challenge that needs no other service. See [Bot protection](docs/guides/bot-protection.md).
- `apiDiscovery` in a policy records the endpoints of an API from its traffic, without values. `fastwaf apis` lists them,
  shows undocumented and open ones and drafts an OpenAPI document. See [API discovery](docs/guides/api-discovery.md).
- `fileScan` in a policy sends uploaded files to ClamAV or an ICAP service before the request goes on. See
  [Scan uploaded files](docs/guides/file-scan.md).
- `csrf` in a policy refuses requests that another site makes a browser send, and `securityHeaders` adds HSTS, CSP and
  other headers to responses. See [Browser security](docs/guides/browser-security.md).

### Changed

- The HTTP requests of one client may hold at most 25 % of the memory budget of a gateway proxy
  (`limits.maxMemoryPercentPerSource` of a `FastWafListenerPolicy`).
- `enabled` of a protection in `overrides` counts as `true` when it is not written, so a policy below cannot turn the
  protection off. See [Merging](docs/concepts/merging.md).
- Data before the first or after the last delimiter of a `multipart/form-data` body is inspected; strict parsing refuses it
  (`multipart.outsideParts`).
- Port 9091 is reserved in the proxies of FastWAF's own Gateways. A listener on it gets `PortUnavailable`.

### Fixed

- Masking a card number inside a JSON number with a fraction or an exponent no longer makes the response invalid JSON.

## [0.2.0] - 2026-12-27

User configuration moves from ConfigMaps and Helm values into objects of its own. The `v1alpha1` API changes in place, and
manifests that use ConfigMap references must be converted with `fastwaf migrate config-maps` (see
[Upgrades](docs/operations/upgrades.md#configuration-in-configmaps)).

### Added

- The FransHub rule feed is built from `rules/cve`, signed and published to GHCR every week and after each pack change.
- Chart value `dataplane.enabled` (default `true`). `false` installs no shared data plane, for installations that only
  serve FastWAF's own Gateways.
- Gateway controller: `HTTP` and `HTTPS` listeners, `HTTPRoute`, `GRPCRoute` and `BackendTLSPolicy`. HTTPS and TLS
  listeners may share a port. A Gateway with HTTP listeners is published only together with the WAF policies of its
  routes, and a rule with an unsupported field answers 500 and is reported in the route's status.
- `BackendTLSPolicy` also applies to the backends of a `TCPRoute`, and of a `TLSRoute` on a `Terminate` listener. New close
  reason `upstream_tls`.
- FastWAF's own Gateway passes responses, WebSocket messages and gRPC messages to the policy extensions that inspect them.
  gRPC calls stay full duplex, and a call that no extension decodes is forwarded after the inspection of its headers.
- `FastWafListenerPolicy.spec.http`: timeouts, HTTP/2 and header limits, parsing relaxations and the source of the client
  address, with platform maxima in `gateway.proxy.limitMaxima`.
- Gateway controller: the `CORS` and `RequestMirror` filters.
- `FastWafRoutePolicy`: authentication with JSON Web Tokens or an OpenID Connect login, compression, caching and WebSocket
  limits for the rules of an `HTTPRoute`, and JSON Web Tokens for a `GRPCRoute`. A rule whose policy cannot be applied
  answers 500. Chart value `gateway.tenancy.identityProviderCIDRs`.
- `FastWafListenerPolicy.spec.http`: `http3` serves HTTP/3 on the UDP port of an HTTPS listener, `cache` gives a listener
  a response cache, `webSocketOverHttp2` offers WebSocket over HTTP/2. Platform maxima `httpCacheBytes` and
  `http3MaxConnections`, metrics `fastwaf_gw_cache_responses_total` and `fastwaf_gw_cache_bytes`.
- A Gateway with HTTP listeners outside `controller.config.watchNamespaces` says so in its status.
- The proxies of FastWAF's own Gateways run the Enterprise plugins with the settings of the data plane: SIEM export,
  shared rate limits, payload capture and the console, and export traces and logs with `otel`. The console works with `dataplane.enabled: false`. Chart value
  `console.tls.gatewayCaBundle`.
- Routes of FastWAF's own Gateways can use headless Services; the proxies connect to the ready endpoints.
- `FastWafProxyConfig`: replicas, resources and Service type of the proxies, named by `parametersRef` of a GatewayClass or
  a Gateway, within `gateway.tenancy.proxyMaxima`. Chart value `gateway.parametersRef`.
- `FastWafApiSpec`: an OpenAPI document as text or gzip, with a status that says whether it parsed. Policies use it with
  `openapi.sources[].apiSpecRef`.
- `FastWafRuleSet`: custom signatures and CVE rule packs, with stage `block` or `count`. Policies use it with
  `signatures.ruleSetRefs` and `virtualPatchRefs`.
- `FastWafInstallation`: a cluster-scoped object for integrations, Traefik and Istio modes, the action for requests without a
  policy, engine limits, the tenant body limit, audit output and client address rules. It replaces the Helm values without
  a restart, and its status shows every value with its source, the edition and the license.
- `FastWafPolicy` fields for more inspection, all in Community: `responseInspection` (validation, data-loss prevention,
  error leaks), `protocols` (`graphql`, `grpc`, `websocket`, `ai`), `ipReputation`, `ddosProtection`,
  `openapi.violationActions` and the limit keys `jwtClaim` and `apiKey` with `rateLimits[].identity`. Each has a guide,
  see [Response inspection](docs/guides/response-inspection.md). `rateLimits[].distributed` counts over all pods
  (Enterprise).
- `FastWafApiSpec` holds GraphQL schemas and protobuf descriptor sets (`type`), and `FastWafRuleSet` holds address lists
  (`type: ipReputation`).
- `Programmed=False` with reason `FieldUnsupported` names a policy field that a Gateway kind cannot carry out.
- Chart values `dataplane.distributedRateLimits` and `networkPolicy.valkeyEgress`.
- `fastwaf migrate config-maps` converts older manifests and rule files.
- Console (Enterprise): multi-cluster overview. Clusters report to a console with `console.hub.enabled` over an
  outgoing connection (`console.federation`), each with its own revocable credential; the overview shows policies,
  coverage, rule versions, license state, decision totals and recent events per cluster, and marks clusters that
  stopped reporting.
- Console (Enterprise): change approval. A policy change is proposed with its difference, risk and effect on routes,
  approved by someone other than its author, and exported as a signed file that `fastwaf console change apply` writes
  with the rights of whoever runs it. The console itself still cannot write to the cluster.
- Console (Enterprise, `compliance.evidence`): a compliance report per cluster and period, mapped to PCI DSS 4.0
  requirement 6.4 and the OWASP Top 10, to print or export as signed JSON.
- SIEM export (Enterprise, `export.siem`): the data plane sends decisions to syslog over TLS, Splunk HEC and HTTPS
  webhooks as ECS or OCSF (`siem.destinations`), through bounded queues that never hold up a request.
- Rule feed (Enterprise, `feeds.virtualPatches`, `feeds.ipReputation`): `fastwaf feed sync` installs CVE rule packs and
  an IP reputation list from a signed feed over HTTPS or OCI (`feed`), counts new rules before they block, refuses
  downgrades, and supports pinning and going back.
- Istio: policies that target an `HTTPRoute`, a `GRPCRoute` or one named rule. Rules on one listener and host that have
  the same name and different policies are refused and reported as `AmbiguousRoute`.
- Envoy Gateway: `GRPCRoute` targets are documented and tested.
- `FastWafInstallation.spec.clientIp.istioGateways`: client address rules of single Istio Gateways.
- Envoy Gateway, Istio and kgateway: the body of a gRPC call to a `GRPCRoute` is not held back. Calls that no extension
  decodes are forwarded after the inspection of their headers, the messages of the others are passed one by one.
- Limits on the size of routes, route settings and API models per namespace and Gateway. A route or policy over one is
  refused with a reason in its status, and the others are not affected.
- Rule feed (Enterprise): instructions for publishing in the GitHub Container Registry.

### Changed

- Every inspection feature is part of Community. The license features `openapi.violationActions`, `response.validation`,
  `response.dlp`, `graphql.schema`, `grpc.schema`, `ratelimit.identityKeys`, `websocket.messages`, `ddos.adaptive` and
  `ai.traffic` no longer exist; a license that names them stays valid.
- FastWAF's own Gateway keeps and reuses connections to HTTP/1.1 backends.
- FastWAF's own Gateway keeps its last configuration when a new one cannot be built.
- With `gateway.enabled`, one controller Deployment (`fastwaf-controller`) runs the WAF controller and the gateway
  controller, with one ServiceAccount and one leader election. The chart values `gateway.controller.*` are removed: the
  `controller.*` values apply, and `controller.resources` should allow more memory. The gateway controller's metrics
  and probes are on port 9091.
- Istio: when several listeners share a port, the routes of each listener run that listener's policy.
- The gateway controller needs the CRDs `HTTPRoute`, `GRPCRoute`, `BackendTLSPolicy`, `FastWafRoutePolicy` and
  `FastWafProxyConfig` to become Ready.
- CA certificates and signing keys of remote sources are PEM fields of the policy (`caCertificates`,
  `signature.publicKey`).
- The controller installs the shipped CVE rule packs itself. `cvePacks.source` is `builtin` or `external`.
- The controller no longer reads the ConfigMaps of tenants.
- Chart: `console.hub.clusters` and `console.networkPolicy.federationFrom`, which had no effect, are replaced by
  `console.hub.staleAfterMinutes` and `console.federation`; `console.approvals` and `console.writeNamespaces` by
  `console.signing` and `console.changes`; `console.siem` by `siem`.
- Console (Enterprise): roles and bindings are `FastWafConsoleAccess` objects in the console's namespace instead of the
  `access.yaml` ConfigMap (`console.access.existingConfigMap` is gone). Changes apply without a restart.

### Removed

- `configMapRef` in `openapi.sources`, `signatures.ruleSetRefs` and `virtualPatchRefs`, `caConfigMapRef`, `publicKeyRef`, and
  the chart value `cvePacks.configMapName`.

### Fixed

- Policies added after the start share the compiled rule set and OpenAPI model that are already in use. Each batch used to
  keep a copy of its own, about 20 MiB for the CRS rules.
- Envoy Gateway: CORS preflight requests of a route with a `CORS` filter run the policy of the route.
- A policy attached only to one rule of a route (`sectionName`) was not bound when neither the route nor its Gateway had a
  policy; the rule got the action for requests without a policy.
- A policy whose specification or rule set had disappeared or could not be fetched was no longer applied after a restart
  of the controller. The last good policies are now stored with their documents and survive a restart.
- A stored policy whose OpenAPI source names no document, as after an upgrade before `fastwaf migrate config-maps`, was
  accepted without that specification. It now reports `ResolvedRefs: False`, and the last good policy stays in force.
- Console: the policy an event ran under was reported as not reconstructable on every installation with CVE packs, and the
  keys for payload capture were not listed.
- Shared rate limits (Enterprise) use a rotated password or CA certificate without a restart.

## [0.1.4] - 2026-12-19

Fixes from following 0.1.3 as a new user: MCP results that the official SDKs rejected, the permissions of the release
tarballs, and documentation. No chart value or CRD changes: `helm upgrade` with chart 0.1.4 updates the images.

### Fixed

- `fastwaf mcp`: some results did not match the tool's own `outputSchema` (`null` where the schema declared an
  object), so MCP clients built on the official SDKs rejected them with "Structured content does not match the tool's
  output schema": `explain_rule` for OpenAPI violation classes and hard rules (`ruleSet`), `validate_policy` for YAML
  that fails the schema check or cannot be compiled (`snapshot`), and `explain` for an audit line without `decidedBy`
  or `decision`. These fields are now declared as an object or `null`, and every tool result is tested against its
  schema.
- Release binary tarballs `fastwaf_<version>_linux_<arch>.tar.gz` held a `./` entry with mode 0700, so extracting
  one changed the permissions of the target directory. They now hold only `fastwaf` (0755), `LICENSE` and `NOTICE`
  (0644), without a directory entry.
- Documentation: the `fastwaf explain` example on the CLI page reads the audit log of every data-plane pod, the
  "Releases and verification" card on the home page shows its icon, the requirements and metadata tables have header
  rows, the "Gateways" navigation entry lines up with its neighbours, and the exclusion example in Tuning false
  positives says to list every rule id the audit log reports for the field (or use `families`).

## [0.1.3] - 2026-12-19

Adds a read-only MCP server for AI agents and `fastwaf explain`, and fixes the getting-started walkthrough found by
following it on a fresh cluster. No chart value or CRD changes: `helm upgrade` with chart 0.1.3 updates the images.

### Added

- `fastwaf mcp`: a read-only MCP server for AI agents (GitHub Copilot, Claude Code, Cursor), over stdio or Streamable
  HTTP. Tools: `list_policies` (policies with mode, targets, state and conditions), `effective_settings` (the effective
  policy of a route or route rule, computed with the controller's merge code), `explain_rule` (rule cards from the rule
  catalog), `validate_policy` (CRD schema check and offline compile, nothing applied), `test_request` (one request
  through the data plane's engine offline, with findings and the exclusions that matched) and `explain`. Cluster tools
  use the caller's kubeconfig and RBAC and only read. The HTTP transport requires a bearer token
  (`FASTWAF_MCP_TOKEN` or `--token-file`) and listens on `127.0.0.1:8790` by default. See
  [MCP server for AI agents](docs/operations/mcp.md).
- `fastwaf explain`: explains an audit log line: the decision, the pipeline step that decided, each finding with its
  rule card, field and match evidence, and a scoped exclusion as `FastWafPolicy` YAML to review (never applied).

### Changed

- Release artifacts: the static binary tarballs contain `NOTICE` next to `LICENSE`, and the source SBOMs name the
  component `fastwaf` with the release version instead of `.`.

### Fixed

- Getting started works as written on a fresh cluster: Envoy Gateway 1.10 is installed without the older Gateway API
  CRDs bundled in its chart (the Gateway API v1.7.0 `safe-upgrades` policy refused them), the first policy creates the
  `orders` backend and shows the `openapi.yaml` it imports, clusters without a LoadBalancer reach the Gateway through
  a port-forward, and the audit log is read from every data-plane pod. Chart and image signatures need cosign 3.x.
- Documentation of exclusions: the audit event names an exclusion as `excludedBy: exclusions/<n>` (its position in the
  effective policy), not by its comment; how to map it back, and that `counted` does not reflect exclusions.
- `fastwaf test` names the most specific contributing policy (as the audit event does) and leaves findings removed by
  an exclusion out of the scored rules.
- Uninstall lists what stays after `helm uninstall` (`fastwaf-controller-state`, `fastwaf-entitlements`, the leader
  Lease).

## [0.1.2] - 2026-12-19

Fixes and additions found by running 0.1.1 against FastProof's OpenAPI document and against browser traffic in a lab:
NDJSON bodies, `propertyNames`, opaque binary uploads, the closest failing `oneOf` branch, and Helm chart fixes for the
Enterprise console. Run `helm upgrade` with chart 0.1.2: the chart changes (see Fixed) need it, and the CRD is updated.
Read the behaviour changes under Changed before you upgrade.

### Added

- `propertyNames` is enforced in request body schemas (OpenAPI 3.1): `type`, `minLength`, `maxLength`, `pattern`,
  `format`, `enum`, `const` and the combinators over them. A failing member name is a `bodySchema` violation with the
  keyword `propertyNames` at the member's pointer. The `spec.unsupported` warning for `propertyNames` is gone.
- NDJSON bodies (`application/x-ndjson`, `application/ndjson`, `application/jsonl`) are inspected line by line as JSON
  documents, with pointers such as `/0/message`. A line over 1 MiB is a `limit_exceeded` (`ndjson.lineTooLong`); a line
  that is not JSON is the finding `ndjson.invalidLine` (score 3, a `parse_error` in strict parsing) and is inspected as
  free text.
- `exclusions[].fields` accepts a `*` segment in body pointers that matches any array index
  (`/body/*/error/message`, `/*/error/message`).
- Tuning guide: the Elastic APM RUM intake (`/intake/v2/rum/events`) and rule 931120 on a span URL that ends in `?`, with
  the exclusion for it ([Tuning false positives](docs/operations/tuning-exclusions.md)).

- PrometheusRule alerts (`metrics.prometheusRule`): `FastWafPolicyNotProgrammed` (a policy stays `Accepted` without
  `Programmed`, `policyNotProgrammedFor`), `FastWafDataPlaneMemoryHigh` (working set above `memoryHighRatio`, default
  0.85, of the data-plane memory limit, `memoryHighFor`) and, with `edition: enterprise`, `FastWafLicenseExpiring`
  (`licenseExpiringDays`, `licenseExpiringFor`). The alert table and the monitoring setup are in
  [Observability](docs/operations/observability.md).
- Chart checks: `scripts/chart-check.sh` covers the trial database ServiceAccount, the collector on a first install in
  Helm TLS mode (`scripts/chart-console-collector-check.py`) and the alert rules (`scripts/chart-alerts-check.py`).
- Documentation: "Writing a specification WAF-ready" and "Known limits" in
  [Positive model](docs/concepts/positive-model.md).

### Changed

- `application/x-ndjson`, `application/ndjson` and `application/jsonl` are in the built-in `bodyLimits.allowedContentTypes`
  (15 built-in ranges, so a gate corpus file may add 17 more): an NDJSON body no longer scores `body.contentTypeNotAllowed`
  (3 points, reason `content_type_mismatch`, 415 in strict parsing) although it has its own parser. A policy that sets
  `allowedContentTypes` replaces the built-in list as before: add the NDJSON types to it when it should accept them.
- NDJSON bodies are judged value by value, as the same lines in a JSON array would be, and not as one string. A payload
  that 0.1.1 blocked because rules such as 932235 or 942190 read the whole body as text is allowed now, and a value that
  a CRS rule reads as an attack on its own is blocked now, as it is in a JSON body (for example rule 931120 on a URL
  value that ends in `?`). Exclude such a member with `exclusions` and the `*` pointer segment.
- A body that matches a declared `*/*` or `application/octet-stream` entry with the schema
  `type: string, format: binary` is opaque whatever `Content-Type` the client sends: it is no longer parsed as JSON,
  form or multipart and validated against the string schema, and its bytes are not scanned by signatures. Body limits
  and decoding still apply. See "Opaque binary bodies" in the positive model page for the trade-off.
- When `oneOf` or `anyOf` fails, the violations of the closest failing branch (the discriminator-selected one when the
  schema has a `discriminator`) follow the `oneOf`/`anyOf` violation, each with its field pointer.

### Fixed

- Kind matrix (`tests/kind/run.sh`): the network steps (image build, kind cluster creation, Gateway API CRDs, chart and
  release-archive downloads) are retried with a doubling wait (`RETRY_ATTEMPTS`, `RETRY_DELAY`, as in `scripts/ci/retry.sh`), so a transient runner
  network failure no longer fails a matrix entry.
- NDJSON bodies are no longer scanned as one raw string: an ANSI escape such as `\u001b[36m` in a log line no longer
  raises rule 920540 (Possible Unicode character bypass).
- End-to-end tests wait up to 90 s (was 20 s) for Envoy to become ready, which was flaky on GitHub runners.
- Helm chart: the trial PostgreSQL pod of the Enterprise console (`console.database.mode: trial`) runs under its own
  ServiceAccount `fastwaf-console-db` (no token mounted, pod and ServiceAccount), instead of the namespace's `default`
  one, so policies that require a dedicated ServiceAccount admit it. Configure it with
  `console.database.trial.serviceAccount.create`, `name` and `annotations`.
- Helm chart: with `tls.internal.mode: helm` the console now has its collector (decision stream) configured on the first
  install. The console read the data-plane CA from a Secret that the same release creates, so on a first install it did
  not exist, `tls.collector` was missing and the collector did not run until a second `helm upgrade`. The chart now takes
  the CA from the certificate it generates in the same render. With `certManager` or `existingSecrets` the CA is still read
  from the data-plane Secret: set `console.tls.dataPlaneCaBundle` or run `helm upgrade` once the Secret exists (the install
  notes say so).

## [0.1.1] - 2026-12-18

The same code as 0.1.0, released again because the 0.1.0 release pipeline did not sign the Helm chart and stopped
before the GitHub release. Install 0.1.1; the 0.1.0 images on Docker Hub and GHCR stay as they are.

### Fixed

- Release workflow: the chart job logs Docker into GHCR, so cosign can push the chart signature.

## [0.1.0] - 2026-12-18

First release.

### Gateways

- Envoy Gateway, kgateway, Istio and Traefik, plus Gateway API v1.7 `ExternalAuth`; the controller writes the gateway
  configuration ("glue") that makes the gateway call the data plane. Known limits: `GRPCRoute` targets on Envoy Gateway
  and route-level targets on Istio are not supported yet; kgateway mutual TLS is not yet verified on kind.
- Mutual TLS between the gateway and the data plane on ports 9002 and 8081 (`tls.gateway.*`, `clientAuth: required|optional`),
  with certificates from cert-manager or Helm, reload without restart, handshake metrics and glue for all four gateways.
- Correct client address behind proxies: the gateway's peer by default, and per-gateway `clientIp` settings (trusted
  proxies and hops, `X-Forwarded-For`, `Forwarded`, a custom header, PROXY protocol); the audit field
  `request.clientIpSource`, metrics and a `ClientIP` condition for bindings that share one peer address.
- The controller reports kgateway `GatewayExtension`s it did not write that call the data plane fail-open in front of
  `failClosed` policies (condition `GatewayFailMode`, metric `fastwaf_controller_fail_open_extensions`).
- Route-level policies raise a shared Gateway's buffer only up to `overrides.bodyLimits.maxBodyBytes` of the Gateway
  policy, else `maxTenantBodyBytes` (default 4 MiB).
- A data-plane pod without a snapshot no longer answers 503 on every route: `snapshot.noSnapshotAction: gateway`
  (default) leaves the decision to each route's own gateway fail mode; `failClosed` keeps the old behaviour.
- With `watchNamespaces`, glue write rights are limited to `glueNamespaces`; generated objects carry an installation id
  label and cleanup removes only the controller's own objects.
- `Forwarded` header parsing follows the quoted-string rules (escapes, unbalanced quotes), so one element can no longer
  run into the next.
- The gateway TLS listeners close connections that send nothing within one second, limit handshakes in progress per
  source address, and make room for new connections when full (handshake results `limited` and `evicted`).
- `fastwaf_streams_total{adapter="ext_proc"}` counts a stream that Envoy resets after the decision as `completed`, not
  `gateway_error`.

### Detection

- OWASP Core Rule Set v4.31.0 signatures translated to a native rule format (rule set 4.31.0-fw.4), paranoia levels 1 to 4,
  anomaly scoring, type-aware scanning, and a native SQL injection and XSS detector; chained rules run on linear-time engines.
- Stricter and more predictable body handling: multipart file parts, bodies without a structured parser, XML encodings
  and `DOCTYPE`, duplicate cookies, path parameters with static rules, JSON keys that differ only in case
  (`limits.json.caseVariantKeys`) and `bodyLimits.allowedContentTypes`.
- Defaults for browser traffic: signatures skip the values of well-known third-party vendor cookies when the value has
  the format of the vendor that sets the cookie (Akamai Bot Manager `_abck` and its siblings, Mixpanel
  `mp_<project>_mixpanel`, IAB `usprivacy`, Xandr `anj`, Parse.ly `_parsely_session`, `_parsely_visitor`,
  `_parsely_slot_click`; checked per vendor, at most 4 KiB, never a value with a comma, semicolon, space or quote; any
  other value is scanned like every other cookie; the rules that read every header value, such as the Log4Shell rules,
  still read the skipped values; `signatures.inspectVendorCookies` turns scanning back on), a `text/plain` request body
  that is one JSON object or array within `limits.json` is inspected as JSON (every other `text/plain` body is still inspected and scored as free
  text, and the check never answers 400 by itself), `text/plain` is in the built-in `bodyLimits.allowedContentTypes`,
  and `limits.maxHeaderBytes` defaults to 16 KiB instead of 8 KiB. Operations that declare the cookie or the body type
  in their OpenAPI document are inspected as before. On the waf-comparison-project legitimate corpus the default profile
  still blocks more than the 1 % target; the numbers, method and known false positives are in
  [False positives on browser traffic](docs/benchmarks/false-positives.md).
- A request body inspected as free text (a `text/plain` body that is not one clean JSON document, a body without
  `Content-Type`, any type without a structured parser) that holds JSON string escapes is also inspected with the
  escapes decoded.
- Limits for body, headers, JSON and multipart input, static rules, virtual patches, and `failClosed` or `failOpen` per route.
- Static rules with `action: tag` and `tags`: a request that is not blocked gets the decision `tag` and the tags in
  `X-Fastwaf-Tags` towards the backend (ext_proc, ext_authz and Traefik forward-auth remove client-sent values);
  the audit event lists them in `decision.tags`.
- The request budget counts the CPU time of the request's own evaluation, with a wall-clock ceiling; at most one
  evaluation runs per CPU and the rest queue. A full queue or an expired deadline gives the reason `overloaded`.
- Not inspected in 0.1: gRPC message bodies, WebSocket frames after the handshake, response bodies, layer 3 and 4 DDoS,
  bots; see [What FastWAF does not inspect](docs/concepts/limits.md).

### Positive model

- Positive security model from Swagger 2.0, OpenAPI 3.0 and 3.1: unknown endpoints, wrong types and malformed bodies
  are caught in `monitor`, `enforce-known` or `strict` mode.
- Specification sources in Community: ConfigMap, inline and `file` (read per namespace under
  `<fileRoot>/<policy namespace>`, plus `sources.fileSourcesSharedDirs`).
- Enterprise: `url`, `git` and `oci` sources with refresh, backoff, last-good copies, pinning and offline signature
  checks, status fields in `status.openapi[]`, the `policy.sourceStale` warning and source metrics; the fetchers ship in
  the Enterprise image.
- Enterprise: per-class actions for OpenAPI violations, `openapi.violationActions` (`block`, `log`, `ignore`), enforced by the data plane.
- Every `x-fastwaf-*` OpenAPI extension takes effect, with a published JSON Schema
  ([OpenAPI extensions](docs/reference/openapi-extensions.md)): `x-fastwaf-skip-signatures` also on properties and on
  query, header and cookie parameters; `x-fastwaf-rate-limit` names a `rateLimits` entry that then counts per operation;
  `x-fastwaf-sensitive` keeps payload snippets out. `status.warnings` now shows route conflicts (`route.conflict`),
  unknown operation limits (`policy.rateLimitUnknown`) and the number of skip-signatures places (`spec.skipSignatures`).
- `fastwaf migrate ingress-nginx` translates ModSecurity annotations and ConfigMap keys of ingress-nginx into
  `FastWafPolicy` objects and reports what it did not translate.

### CVE packs

- Rule packs for Strapi, Spring, Next.js, WordPress, Drupal and GitLab, delivered by the chart apart from the binary,
  on by default in every policy and the baseline policy, with `virtualPatchDefaults`, `virtualPatchRefs`, `cvePacks.*`
  and `virtualPatchOverrides.enforcedPacks` for Gateway owners.
- Packs can be released on their own (`rules-v*` tags: signed archive and OCI artifact); `cvePacks.source: external`
  lets the chart use a ConfigMap filled from such a release.
- Rules can be scoped with `scope` (`methods`, `paths`); a scope only narrows where a rule runs.
- Rule catalog `rules/catalog.json`: one card per rule of the CRS rule set, the built-in rules and the CVE packs, with
  plain-language text and tuning snippets, generated by `fastwaf-crs catalog`.
- Rule updates, packs 2026.12.0: `strapi-0001`, `strapi-0002` (CVE-2026-27886), `nextjs-0001` (CVE-2025-55182),
  `nextjs-0002` and `nextjs-0003` (CVE-2026-75604), `spring-0001` and `spring-0002` (CVE-2026-47884),
  `wordpress-0001` to `wordpress-0003` (CVE-2026-87902, CVE-2026-63030, CVE-2026-60137), `drupal-0001` to `drupal-0003`
  (CVE-2026-9082, CVE-2026-132165) and `gitlab-0001` (CVE-2026-85706). `nextjs-0003`, `spring-0001` and
  `spring-0002` only count.

### Rate limits

- Local rate limits are enforced (`rateLimits`, keys `clientIP`, `route`, `clientIPAndRoute`): 429 with `Retry-After`
  (`rate_limited`), counted per data-plane pod in a bounded key table, logged as `wouldBe: block` in monitor and shadow mode.
- The audit event gains `hardContext` (kind `rateLimit`); new metrics `fastwaf_rate_limit_keys` and
  `fastwaf_rate_limit_evictions_total`, and a `binding` label on `fastwaf_rate_limited_total`.
- The controller warns (`policy.rateLimitIgnored`) when `identity` or `distributed` cannot apply; both are later Enterprise releases.
- Key tables of a pod share one memory budget, `rateLimits.maxKeys` (1,048,576 keys, about 128 MiB), next to the
  per-limit `rateLimits.maxKeysPerLimit`; keys that do not fit share an overflow bucket
  (`fastwaf_rate_limit_overflow_total`). The sizing guide now gives the measured memory per key.
- Requests without a client address share one key in `clientIP` and `clientIPAndRoute` limits instead of skipping them
  (`fastwaf_rate_limit_no_client_total`), and IPv6 addresses that carry an IPv4 address (NAT64, 6to4, Teredo,
  IPv4-compatible) count as that IPv4 client.

### Operations

- One Helm chart with a values schema, internal certificates through cert-manager or Helm, NetworkPolicy, a restricted
  Pod Security profile, and optional ServiceMonitor and PrometheusRule objects (including `FastWafShedding`).
- Data-plane autoscaling on by default (`cpu`, 2 to 10 replicas); modes `keda` and `prometheusAdapter` scale on a
  saturation ratio and an admission delay exported by the data plane.
- The data plane requests 512Mi of memory by default; `docs/operations/sizing.md` gives the memory measured in a
  3-hour soak (about 300 MiB resident per pod with the CRS at PL1) and the regex search caches behind it.
- Prometheus metrics, JSON audit log with a request id that also appears in the block response, the W3C trace id in
  audit events, a Grafana dashboard with a "Find request" row, and go-ftw markers.
- OTLP export of traces and logs over gRPC or HTTP/protobuf, configured by the standard `OTEL_*` variables or
  the chart's `otel.*` values: a `fastwaf.inspect` span per inspected request as a child of the gateway's
  `traceparent` (decision, policy, binding, route, deciding step, rule ids of a block, body size, WAF time; no header
  values, cookies, query values or bodies), `fastwaf.reconcile` spans in the controller, and every log event and audit
  event as an OTLP log record with trace and span ids. Bounded queues and batch export off the request path; drops
  are counted in `fastwaf_otlp_dropped_total`. Off, with no exporter, when no endpoint is set.
- Offline commands that run the controller's and the data plane's own code: `fastwaf compile`, `test` (HAR files),
  `conformance` (go-ftw tests from OpenAPI), `glue`, `snapshot inspect`, `check-config` and `rules gate`.
- The controller re-checks references and pins on every pass, keeps the last good rules and license state across
  restarts, and writes a non-secret entitlement summary to ConfigMap `fastwaf-entitlements`.
- Multi-arch (amd64, arm64) distroless, non-root image `franshub/fastwaf` and `ghcr.io/frans-hub-io/fastwaf`; static
  Linux binaries built with mimalloc, fat LTO and one codegen unit.
- Signed releases: keyless cosign signatures for images, the Helm chart and the rule pack, SPDX and CycloneDX SBOMs,
  build provenance and a signed checksum file; see [Releases and verification](docs/operations/releases.md).
- Event detail in the audit event (contract §15.12): `decidedBy` and a compact per-step `trace`; per-finding
  `severity`, `aboveBlockingParanoia` and `match` metadata (target, operator, the rule's own phrase, libinjection
  fingerprint, XSS context and blacklist entry, match position, which transforms changed the value) on at most eight
  findings; `hardContext` for static rules, body, header and parser limits, protocol checks, parser errors, virtual
  patches and the failure mode besides rate limits; the safe request context `request.headers` (a normalised allowlist,
  withheld when an injection rule matched in it), `headerNames`, `cookieNames`, `bodyNames`, `sizes`; `ruleSets`; an
  8 KiB cap with `detailTruncated`. Computed only for recorded events. `fastwaf-libinjection` gains
  `detect_xss_reason` and `detect_sqli_span`.

- New pages: [Gateway hardening](docs/operations/gateway-hardening.md) (HTTP/2 flood settings per gateway and FastWAF's
  own connection limits), measured memory per policy and per in-flight request in
  [Sizing and limits](docs/operations/sizing.md) (`fastwaf-memcheck` reproduces the figures), and where `x-request-id`
  appears per gateway in [Request id](docs/concepts/request-id.md).

### Console (Enterprise)

- Helm templates behind `console.enabled` (off by default, `edition: enterprise` only): Deployment and Service in the
  console's namespace, read-only RBAC, NetworkPolicies, a migration hook Job, a trial database, an HTTPRoute with its
  policy, and the event engine choice (`postgres` or `greptimedb`).
- The data plane's internal listener authorizes each call by identity (controller or console), each with its own CA and
  exact SAN; metric `fastwaf_peer_rpc_total`. The console reads decisions over the decision-stream plugin.
- Not in 0.1: console multi-cluster overview, change approval, SIEM export and compliance evidence.
- Namespace-scoped console users see only their namespaces in the coverage view and spec counts; cluster-wide rule hit
  counts need `packs:read` in every namespace.
- The live tail re-checks the caller's sign-in and permissions about every minute and ends after 15 minutes; one user or
  token may keep three tails per replica, and a replica runs two exports at once.
- The decision stream sends its key dictionary in messages of at most 1 MiB, ends when the collector's certificate
  expires, and the collector ignores key ids beyond the announced table size.
- The console refuses a mask key shorter than 32 bytes. Overview WAF-time percentiles cover at most the last 24 hours.
- An internal-listener certificate gets no identity when both the controller and the console CA verify it.
- Encrypted payload capture (feature `events.payloadCapture`, off by default): a policy opts in with
  `payloadCapture` (`enabled`, `maxBytes`, `maxSnippets`, `keyId`, `neverFields`); the controller accepts it only
  with the feature (otherwise `LicenseRequired`, the field is left out and frozen like other Enterprise settings),
  checks the installation keys (`payloadCapture.keys` in the chart: P-256 public keys, key ids, namespaces) and a
  policy's `keyId`; the data plane seals snippets only for policies that opted in and only for keys its own
  configuration holds (`no_key` otherwise). The console collector stores at most `collector.payloadBytesPerMinute`
  bytes of envelopes per minute (default 1 MiB).
- The console asks every data-plane pod what it runs (the `Describe` call): the overview shows each pod's snapshot
  and drift between pods, and policies whose specifications or rule sets live in ConfigMaps no longer show as
  uninspected: their effective settings, route coverage and operation catalogue come from a plan with stand-in
  sources and from the pods, marked with the pod and snapshot they came from.
- Known issue: when one Helm upgrade rolls the console and the data plane together, the new collector does not open a
  session to a data-plane pod that is already draining, so the console records one gap per old pod and misses the
  decisions counted during its drain window. Traffic and enforcement are not affected. Upgrading the data plane on
  its own drains cleanly. A fix is planned for 0.1.1.

### Licensing

- Open core: Community is Apache-2.0; Enterprise is activated by an offline signed license file, verified locally by
  the controller only, with no phone-home. An expired license freezes Enterprise settings and never weakens protection.
- Edition binaries can add subcommands and `check-config` roles to the `fastwaf` parser and plug into the data plane
  (exporters, internal services, a read-only snapshot view); the Community command line is unchanged.
- A root `NOTICE` lists the bundled third-party material (OWASP CRS, libinjection); the image carries `LICENSE` and the
  notices under `/usr/share/doc/fastwaf/`.
- `MERGE_CODE_VERSION` names the behaviour of chain building, merge and lowering; a golden test guards it.

### Security

- `cargo vet` runs in CI with audits imported from public audit sets; the remaining crates are recorded as exemptions in
  `supply-chain/`.
- Release binaries embed their dependency list (cargo-auditable), so the image SBOMs name the Rust crates compiled into
  FastWAF, not only the base image packages.
- The data plane has no Kubernetes API access and no egress; block responses name neither the rule nor the product.
- Controller to data plane traffic uses mutual TLS with per-method identity checks; Secrets are read by name only
  (license, remote-source credentials), through Roles scoped to those names.
- `fastwaf rules gate` checks CVE rule packs against attack samples, variants, legitimate corpora and a time budget
  before release.
- A route-level policy that does not merge with the Gateway owner's policy no longer takes its routes out of the
  owner's settings: the route keeps the Gateway and listener policies, and the owner's policy reports
  `RoutePolicies=False` (reason `TenantMergeFailed`).
- Remote specification sources (Enterprise) are fetched in the background with bounded concurrency per namespace, so
  slow origins no longer delay other policies; the remote document cache has per-namespace and total limits and drops
  documents no policy uses; access to credential Secrets and referenced ConfigMaps is re-checked on every reconcile;
  `refreshInterval` is at most `24h`.
- Credential Secrets of remote sources must list where the credentials may be sent
  (`fastwaf.franshub.io/source-hosts`, scheme, host and port).
- Payload capture (Enterprise): the controller checks each `payloadCapture.neverFields` pattern the way the data plane
  matches it (case-insensitive, same size limit) and rejects the policy otherwise; the data plane compiles the patterns
  one by one, so a long list always applies, and captures nothing for a policy whose list does not compile.
- Offline commands validate object and reference names like the API server, escape control characters in text
  output, write output files without following existing symbolic links, show only verified objects in
  `snapshot inspect`, and bound the size of generated conformance samples.
- A route attached to several Gateways or listeners whose policies differ is bound to one policy that keeps the
  `overrides` of every parent's Gateway and listener policy; before, the policy of the first parent was used for all
  of them, so a second parent could take the route out of a Gateway owner's `overrides` (including
  `enforcedPacks`). The per-policy glue of kgateway, Traefik and `ExternalAuth` gets the same treatment for every
  route it covers. When the owners' `overrides` contradict each other the route is denied (static rule
  `fastwaf-conflicting-overrides`) and `Programmed=False, AmbiguousRoute` is reported on the route-level policies
  (without them, on the owner policies in the route's namespace; owners in other namespaces get a warning); a route
  served through several parents without conflict no longer makes the owner's policy `Programmed=False`. Merge-code
  version 3.
- Route attachment follows the listener's `hostname` and `allowedRoutes` (namespaces `Same`/`All`/`Selector`, kinds)
  and the route's `hostnames`; before, a `parentRef` without `sectionName` and `port` attached the route to every
  listener of the Gateway, so a listener policy's `overrides` reached routes that listener does not serve, and two
  hostname-scoped listener policies with contradicting `overrides` denied every such route of the Gateway. The
  controller now reads Namespace labels (RBAC: `get`, `list`, `watch` on `namespaces`; with `watchNamespaces` only
  those namespaces by name). Offline commands read `Namespace` documents for selector labels.
- Traefik: the Middleware forwards the request body when a virtual patch or CVE rule pack rule reads
  `multipart.filenames` or `multipart.partHeaders` (before, only `body.*` targets counted); a Middleware that does not
  forward the body adds the warning `glue.bodyNotForwarded`, because body limits and body parsing do not apply then.
- The data plane refuses a snapshot stream that was authorized under the previous controller CA and sends its `Hello`
  after a CA change.
- Gateway TLS: in `helm` and `certManager` modes the data plane accepts only client certificates with the chart's
  client SAN (`fastwaf-gateway-client`); `tls.gateway.clientSans` sets the list.
- The release workflow publishes and signs the chart and the rule pack only after the image job, which waits for the
  `release` environment, and a rule pack released on its own (`rules-v*`) is signed only after the same environment
  approves; the CRS watcher checks the candidate artifact before its pull request job commits it.
- A request body that the gateway delivers below `maxBodyBytes` but without its end (HTTP/2 or HTTP/3 request
  trailers, a gateway buffer smaller than the limit) is inspected before `oversizeAction` applies: it is complete
  when `content-length` matches, a block found in the received part blocks, and `allowUninspected` covers only the
  part that was not received.
- Static `allow` and `tag` rules and per-operation relaxations (`x-fastwaf-mode: monitor`,
  `x-fastwaf-skip-signatures`, a larger `x-fastwaf-max-body`) apply only to paths that are already in normalized form;
  a path FastWAF resolved itself (dot segments, repeated slashes, `;`, `\`, `%2F`) gets the stricter treatment.
- Every value of a declared query parameter sent more than once is scanned by signatures, as for cookies.
- A request whose headers announce a body that the gateway did not send, while the policy inspects bodies, is no longer a
  plain allow: decision `log`, audit note `body.notDelivered` and `fastwaf_body_not_delivered_total`; ext_proc with
  request body mode `NONE` decides on the headers instead of waiting for a body.
- Report vulnerabilities as described in [SECURITY.md](SECURITY.md).

[Unreleased]: https://github.com/frans-hub-io/fastwaf/compare/v0.6.0...HEAD
[0.6.0]: https://github.com/frans-hub-io/fastwaf/releases/tag/v0.6.0
[0.5.1]: https://github.com/frans-hub-io/fastwaf/releases/tag/v0.5.1
[0.5.0]: https://github.com/frans-hub-io/fastwaf/releases/tag/v0.5.0
[0.4.0]: https://github.com/frans-hub-io/fastwaf/releases/tag/v0.4.0
[0.3.0]: https://github.com/frans-hub-io/fastwaf/releases/tag/v0.3.0
[0.2.0]: https://github.com/frans-hub-io/fastwaf/releases/tag/v0.2.0
[0.1.4]: https://github.com/frans-hub-io/fastwaf/releases/tag/v0.1.4
[0.1.3]: https://github.com/frans-hub-io/fastwaf/releases/tag/v0.1.3
[0.1.2]: https://github.com/frans-hub-io/fastwaf/releases/tag/v0.1.2
[0.1.1]: https://github.com/frans-hub-io/fastwaf/releases/tag/v0.1.1
[0.1.0]: https://github.com/frans-hub-io/fastwaf/releases/tag/v0.1.0
