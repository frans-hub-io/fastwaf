# Editions

FastWAF has two editions built from the same core.

**Community** is Apache-2.0 and protects traffic completely: every inspection feature is in it. **Enterprise** adds
management, scale and compliance features, activated by an offline license file. There are no quantity limits in
Community: no limit on requests, routes, policies, specifications or replicas.

The principle: *protecting traffic is free; managing it at scale and proving compliance are paid.*

## Feature comparison

| Area | Community | Enterprise |
|---|---|---|
| Gateways | Envoy Gateway, kgateway, Istio, Traefik, ExternalAuth and [FastWAF's own gateway](gateway/index.md) (preview) | same |
| `FastWafPolicy`, controller, hot reload, fail open or closed | yes | yes |
| Signatures: CRS-class rules, paranoia levels 1 to 4, anomaly scoring, SQLi and XSS detector | yes | yes |
| Virtual patches (manual), static rules, limits (body, headers, JSON, multipart) | yes | yes |
| CVE rule packs for protected products, shipped with the chart and on by default (`virtualPatchDefaults`, `virtualPatchRefs`); the same rules in both editions, released in signed rule packs | yes | yes |
| Positive model from Swagger 2.0, OpenAPI 3.0 and 3.1, several specifications per policy, `monitor`, `enforce-known` and `strict` modes, type-aware scanning | yes | yes |
| Specification sources: `FastWafApiSpec`, inline, file | yes | yes |
| Local rate limiting per data-plane pod (per client address, route), 429 with `Retry-After` | yes | yes |
| Per-class actions for OpenAPI violations (`block`, `log`, `ignore`) | yes | yes |
| Response validation, data-loss prevention and masking, error and stack-trace leak protection ([Response inspection](guides/response-inspection.md)) | yes | yes |
| [GraphQL](guides/graphql.md) limits and schema, [gRPC](guides/grpc.md) messages with descriptors, [WebSocket](guides/websocket.md) messages, [MCP and LLM traffic](guides/ai-traffic.md) | yes | yes |
| [IP reputation](guides/ip-reputation.md) with your own address lists, [adaptive layer-7 DDoS protection](guides/ddos-protection.md) | yes | yes |
| [Rate limits per user or API key](guides/rate-limit-identity.md) | yes | yes |
| Prometheus metrics, JSON audit log (with the W3C trace id), Grafana dashboard, go-ftw markers | yes | yes |
| Specification sources from URL, Git, OCI, with refresh interval, pinning and signatures | | yes |
| [Shared rate limits](guides/shared-rate-limits.md): one count over all pods | | yes |
| [Signed rule feed](operations/rule-feed.md): CVE packs and IP reputation pulled into the cluster automatically, new rules staged in `count` before `block`, version pinning and rollback | | yes |
| Response service level for new CVE rules | | yes (later release) |
| Management console, read-only towards the cluster: events, request-id lookup, policies, coverage, license; OIDC sign-in and roles ([Console](operations/console.md)) | | yes |
| Encrypted payload capture: short snippets around a match, sealed in the data plane for your public key and opened only in the browser; opt-in per policy (`payloadCapture`, feature `events.payloadCapture`) | | yes |
| Console [multi-cluster overview](operations/console.md#several-clusters) | | yes |
| Console [change approval](operations/console.md#change-approval) by a second person | | yes |
| [SIEM export](operations/siem-export.md): syslog over TLS, Splunk HEC, HTTPS webhook; ECS and OCSF | | yes |
| Console [roles and bindings](operations/console.md#who-may-do-what) as Kubernetes objects | | yes |
| [Compliance evidence](operations/console.md#compliance-evidence): PCI DSS 4.0 6.4, OWASP Top 10; print or signed JSON | | yes |
| Long-term support branches, support with a service level | | yes |

CVE rule content is not held back from Community: every CVE rule is released in the Community rule pack. The
Enterprise feed adds delivery (automatic, staged and pinned), not different rules. See
[how new rules arrive](operations/releases.md#how-new-cve-rules-arrive).

"Later release" means planned: the license can already grant these features. What neither edition inspects is on
[What FastWAF does not inspect](concepts/limits.md).

## Images

| Edition | Image |
|---|---|
| Community | `docker.io/franshub/fastwaf` |
| Enterprise | `docker.io/franshub/fastwaf-enterprise` |

The Community image contains no Enterprise code. The Enterprise image without a license behaves exactly like Community,
so you can deploy it in advance. Both use the same chart and the same tag:

```yaml
edition: enterprise
license:
  existingSecret: fastwaf-license
```

## The offline license

A license is a signed JSON file. Verification is entirely local.

```sh
kubectl -n fastwaf-system create secret generic fastwaf-license --from-file=license.json=./license.json
helm upgrade fastwaf oci://ghcr.io/frans-hub-io/charts/fastwaf --version 0.2.0 -n fastwaf-system --reset-then-reuse-values \
  --set edition=enterprise --set license.existingSecret=fastwaf-license
```

- **A Secret, nothing else.** The controller reads the Secret through the API (a Role allows `get` on that one
  name). It is not mounted into a pod and the data plane never sees it.
- **No phone-home.** Nothing contacts a license server, in any state. There is no telemetry.
- **What it states:** licensee, validity period, granted features, and optionally the clusters it is valid for.
  A license can be bound to a cluster, identified by the UID of the `kube-system` namespace.
- **Only the controller evaluates it**, never the request path: a license can never change how a request is
  handled.
- **Usage report (optional):** an Enterprise command can print which policies use which features, for audit,
  without any network call.

### Life of a license

| State | Effect |
|---|---|
| No Secret, or not yet valid | Community behaviour; policies that use Enterprise fields report `LicenseRequired` |
| Valid | features granted |
| Expiring (last 30 days) | granted; condition `Licensed=True`, reason `LicenseExpiring`; a daily event |
| Grace period (`grace_days` in the license) | granted; reason `LicenseGracePeriod` |
| Expired | **Enterprise settings freeze** (below) |

### What happens on expiry

Traffic protection never stops. When a license expires (after the grace period):

- policies keep running exactly as they were; protection is not weakened;
- Enterprise settings that were already accepted keep applying;
- **new or changed Enterprise settings are rejected** with `Accepted=False`, reason `LicenseRequired`, and the
  previous Enterprise settings stay in effect;
- Community settings always apply, also in a frozen state; you can still change policies, add virtual patches or
  exclusions, and update the Community parts of a policy;
- you may remove Enterprise fields while frozen;
- a renewed license is picked up on the next reconcile and the pending changes are accepted.

A broken, deleted or invalid license Secret after a valid license was seen is treated like an expiry: it freezes, it does
not drop protection. The controller keeps a copy of the last valid license for that and checks its signature again on
every evaluation. A clock moved backwards is detected using a recorded high-water mark of observed time; licensing
time keeps advancing from that mark and never falls behind the API server's timestamps on the license objects.

## Getting a license

Contact info@franshub.io.
