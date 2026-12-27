# MCP server for AI agents

`fastwaf mcp` serves the [Model Context Protocol](https://modelcontextprotocol.io/), so a coding agent in your editor
(GitHub Copilot in VS Code, Claude Code, Cursor or any other MCP client) can answer questions about FastWAF in your
cluster: which policies exist and whether they are programmed, what a route's effective settings are, what a rule
detects, whether a policy change would compile, how a sample request would be decided, and why a request in the audit
log was blocked.

The server is **read-only**. Cluster tools read with your kubeconfig and its RBAC (`get` and `list` only); the other
tools run the controller's offline compile and the data plane's engine inside the `fastwaf` process. No tool writes to
the cluster, the gateway or a file. When a tool suggests a change, such as a scoped exclusion, it returns the YAML as text
for you to review and commit through your usual process. FastWAF itself calls no AI service.

The MCP server is part of the Community edition. The Enterprise console adds its own tools over the console API
(planned).

!!! note "Release"
    `fastwaf mcp` and `fastwaf explain` are new in 0.1.3.

## Install

`fastwaf mcp` is a subcommand of the same `fastwaf` binary that runs the controller and the data plane. It runs where
the agent runs, usually on your workstation, next to your kubeconfig.

| Platform | How |
|---|---|
| Linux (amd64, arm64) | the static binary from the GitHub release, `fastwaf_<version>_linux_<arch>.tar.gz` (verify it as in [Releases and verification](releases.md)) |
| macOS, Windows, other | build it: `cargo install --locked --git https://github.com/frans-hub-io/fastwaf fastwaf` (Rust toolchain from `rust-toolchain.toml`) |
| Any host with Docker | the Community image with your kubeconfig mounted read-only, see [Container](#container) |

Use the binary of the FastWAF version installed in the cluster: `effective_settings` computes with the binary's own
merge code and says so when the controller publishes a different merge-code version.

## Run

### stdio (default)

The MCP client starts the server as a child process and talks JSON-RPC over its standard input and output:

```sh
fastwaf mcp
fastwaf mcp --context prod-eu --fastwaf-namespace fastwaf-system
```

Nothing listens on the network. Diagnostics go to standard error. The server stops when the client closes its input.

### Streamable HTTP

For clients that connect to a URL, or to share one server between several local clients:

```sh
export FASTWAF_MCP_TOKEN="$(openssl rand -hex 32)"
fastwaf mcp --transport http
# fastwaf mcp: listening on http://127.0.0.1:8790/mcp
```

- The endpoint is `/mcp` (Streamable HTTP, stateless, JSON responses).
- **A bearer token is required.** The server reads it from `FASTWAF_MCP_TOKEN` or from `--token-file PATH` (the first
  line, surrounding whitespace removed); it refuses to start without one. Tokens must have at least 16 printable
  characters. A request without `Authorization: Bearer <token>`, or with another token, gets `401`.
- **It listens on `127.0.0.1:8790` by default.** Change it with `--listen`. The server accepts only the `Host` names
  `localhost`, `127.0.0.1` and `::1` (protection against DNS rebinding); when you listen on another address, add the name
  clients use with `--allowed-host`. Requests that carry a browser `Origin` header are refused.
- Anyone who reaches the port and holds the token reads the cluster with **your** kubeconfig. Keep the default loopback
  address unless you need otherwise, and do not run the HTTP transport with a kubeconfig that is more powerful than the
  people who hold the token.

### Flags

| Flag | Default | Meaning |
|---|---|---|
| `--transport` | `stdio` | `stdio` or `http` |
| `--listen` | `127.0.0.1:8790` | address of the HTTP transport |
| `--token-file` | `FASTWAF_MCP_TOKEN` | file with the bearer token of the HTTP transport |
| `--allowed-host` | loopback names | extra `Host` value the HTTP transport accepts (repeatable) |
| `--kubeconfig` | `KUBECONFIG`, `~/.kube/config`, then the in-cluster service account | kubeconfig file |
| `--context` | current context | kubeconfig context |
| `--fastwaf-namespace` | `fastwaf-system` | namespace FastWAF is installed in |
| `--controller-config-map` | `fastwaf-controller-config` | the controller's configuration ConfigMap in that namespace (`<release>-controller-config` with another Helm release name) |

The cluster client is created on the first cluster tool call, so the offline tools work without any kubeconfig.

### Container

```sh
docker run --rm -i --user "$(id -u)" -v "$HOME/.kube/config:/kube/config:ro" \
  docker.io/franshub/fastwaf:<version> mcp --kubeconfig /kube/config
```

`--user` lets the image's process read a kubeconfig that only you may read. The API server must be reachable from the
container (a kubeconfig that names `127.0.0.1` points at the container itself).

Kubeconfigs that call an exec credential plugin (cloud CLIs) need that plugin inside the container; use the binary
instead.

## Connect a client

### VS Code and GitHub Copilot

`.vscode/mcp.json` in your repository, stdio:

```json
{
  "servers": {
    "fastwaf": {
      "type": "stdio",
      "command": "fastwaf",
      "args": ["mcp", "--context", "prod-eu"]
    }
  }
}
```

or over HTTP, with VS Code keeping the token in its secret storage:

```json
{
  "inputs": [
    {"type": "promptString", "id": "fastwaf-mcp-token", "description": "FastWAF MCP token", "password": true}
  ],
  "servers": {
    "fastwaf": {
      "type": "http",
      "url": "http://127.0.0.1:8790/mcp",
      "headers": {"Authorization": "Bearer ${input:fastwaf-mcp-token}"}
    }
  }
}
```

### Claude Code

```sh
claude mcp add fastwaf -- fastwaf mcp --context prod-eu
```

or over HTTP:

```sh
claude mcp add --transport http fastwaf http://127.0.0.1:8790/mcp \
  --header "Authorization: Bearer $FASTWAF_MCP_TOKEN"
```

### Any other client

Most clients take the same `command` and `args` (stdio) or `url` and `headers` (HTTP), for example Cursor's
`.cursor/mcp.json`:

```json
{
  "mcpServers": {
    "fastwaf": {"command": "fastwaf", "args": ["mcp"]}
  }
}
```

A quick check of the HTTP transport with curl:

```sh
curl -s http://127.0.0.1:8790/mcp \
  -H "Authorization: Bearer $FASTWAF_MCP_TOKEN" \
  -H 'content-type: application/json' -H 'accept: application/json, text/event-stream' \
  -d '{"jsonrpc": "2.0", "id": 1, "method": "tools/list"}'
```

## RBAC

Cluster tools act as the user of the kubeconfig. They need only reads:

| Tool | Reads |
|---|---|
| `list_policies` | `list` `fastwafpolicies` (all namespaces, or the namespace given) |
| `effective_settings`, `test_request` without YAML | `list` `fastwafpolicies`, `gatewayclasses`, `gateways`, `httproutes`, `grpcroutes`, `referencegrants` in all namespaces; `list` `fastwafinstallations`; `get` the `fastwafapispecs` and `fastwafrulesets` the policies reference; in the FastWAF namespace `list` `fastwafrulesets` and `get` the ConfigMaps `fastwaf-controller-config` and `fastwaf-entitlements` |
| `explain_rule`, `validate_policy`, `explain`, `test_request` with YAML | nothing |

A refused read is a tool error with the API server's message, for example
`list fastwafpolicies: the API server refused (403 Forbidden): ... cannot list resource "fastwafpolicies" ...`. When an
optional object cannot be read, the tool still answers and lists what it assumed instead in `notes` (built-in
controller defaults, no installed CVE packs).

A read-only role for an agent's own account:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: fastwaf-mcp-reader
rules:
  - apiGroups: ["fastwaf.franshub.io"]
    resources: ["fastwafpolicies", "fastwafapispecs", "fastwafrulesets", "fastwafinstallations"]
    verbs: ["get", "list"]
  - apiGroups: ["gateway.networking.k8s.io"]
    resources: ["gatewayclasses", "gateways", "httproutes", "grpcroutes", "referencegrants"]
    verbs: ["get", "list"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: fastwaf-mcp-reader
  namespace: fastwaf-system
rules:
  - apiGroups: [""]
    resources: ["configmaps"]
    resourceNames: ["fastwaf-controller-config", "fastwaf-entitlements"]
    verbs: ["get"]
```

Bind both to the user or group with a ClusterRoleBinding and a RoleBinding. Without access to a `FastWafApiSpec` or
`FastWafRuleSet` that a policy references, the tool reports the object as unreadable in `notes` and computes without it.

## Tools

Every tool has a description written for the model, a JSON Schema for its arguments (unknown arguments are refused)
and for its result, and the annotations `readOnlyHint: true`, `idempotentHint: true`, `openWorldHint: false`. Results
are structured JSON (`structuredContent`, with the same JSON as text for older clients). The names and conventions
are the same as in the FastMock and FastProof MCP servers: snake_case tool names, camelCase arguments.

| Tool | Reads | Returns |
|---|---|---|
| [`list_policies`](#list_policies) | cluster | FastWafPolicy objects with mode, targets, state and conditions |
| [`effective_settings`](#effective_settings) | cluster or YAML | the effective policy of a route or route rule, with the contributing policies |
| [`explain_rule`](#explain_rule) | rule catalog | the rule card of a rule id |
| [`validate_policy`](#validate_policy) | YAML | CRD schema errors and the offline compile result, nothing applied |
| [`test_request`](#test_request) | cluster or YAML | the decision for one sample request, with findings and matched exclusions |
| [`explain`](#explain) | an audit line | the decision explained, with a scoped exclusion to review |

### list_policies

| Argument | Type | Meaning |
|---|---|---|
| `namespace` | string | only this namespace (default: every namespace you may list) |
| `name` | string | only policies whose name contains this text |

Each policy has `namespace`, `name`, `generation`, `mode` and `modeFrom` (`overrides` or `defaults`; `null` when the
policy sets no mode and inherits it), `shadow` when set, `targets`, `state` (`programmed`, `accepted`, `conflicted`,
`target_not_found`, `license_required`, `invalid`, or `pending` before the controller wrote a status), `ancestors` with
their conditions (see [Conditions and reasons](../reference/conditions.md)), `statusStale: true` when a condition was
written for an older generation, and the status `openapi`, `virtualPatchPacks` and `warnings`.

Example (`{}` on a kind cluster with FastWAF installed from the chart; one policy shown, the pack list shortened):

```json
{
  "total": 2,
  "policies": [
    {
      "namespace": "shop", "name": "orders-api", "generation": 1,
      "mode": "enforce-known", "modeFrom": "defaults",
      "targets": ["HTTPRoute orders"],
      "state": "programmed",
      "ancestors": [{
        "ancestor": "HTTPRoute shop/orders",
        "conditions": [
          {"type": "Accepted", "status": "True", "reason": "Accepted", "message": ""},
          {"type": "fastwaf.franshub.io/ResolvedRefs", "status": "True", "reason": "ResolvedRefs", "message": ""},
          {"type": "fastwaf.franshub.io/Programmed", "status": "True", "reason": "Programmed", "message": "2/2 data-plane pods at sequence 2"},
          {"type": "fastwaf.franshub.io/VirtualPatchPacks", "status": "True", "reason": "Enabled", "message": "default: drupal 2026.12.0 (3 rules), ..."}
        ]
      }],
      "virtualPatchPacks": [{"pack": "drupal", "product": "Drupal core", "version": "2026.12.0", "rules": 3, "source": "default", "...": "..."}]
    }
  ]
}
```

### effective_settings

| Argument | Type | Meaning |
|---|---|---|
| `route` | string, required | `[httproute/|grpcroute/]<namespace>/<name>[/rule/<index>]`, the audit log's `binding.ref` format |
| `manifests` | string | multi-document YAML to compute from instead of the cluster: policies with the Gateways, routes, FastWafApiSpecs and FastWafRuleSets they use (missing targets get stand-ins) |
| `specs` | array | OpenAPI documents for the policies' OpenAPI sources: `{name, fileName, content}` |
| `gatewayKind` | string | gateway kind of stand-in GatewayClasses: `envoy-gateway` (default), `kgateway`, `istio`, `traefik` |

Without `manifests` the tool reads what the controller reads (policies, GatewayClasses, Gateways, HTTPRoutes,
GRPCRoutes, ReferenceGrants, the referenced specs and rule sets, the FastWafInstallation, the controller's configuration and installed CVE packs) and runs
the controller's own target analysis, [merge](../concepts/merging.md) and lowering over it, offline. The result has
`bound` and the data plane's `binding` reference, the effective `policy` (most specific contributor and digest), the
`chain` of contributing policies with their attachment levels (least specific first), `effective` (the effective
policy exactly as the data plane receives it: mode, failure mode, block response, limits, body, normalization, static
rules, virtual patches, signatures, exclusions, rate limits, timeouts, audit; its `origins` list the most specific
contributor first), `contributors` with their state in the cluster and offline and their failures, and `mergeCodeVersion` (`computed` by this binary, `controller` as the controller publishes it, `matches`).
An unmapped route has `bound: false`, the reason and the installation's unmapped action. Offline, routes count as
accepted by the Gateways they name; the controller in the cluster also waits for the gateway's own route status.

Example (`{"route": "httproute/shop/orders"}`, a Gateway policy `shop-baseline` with `mode: monitor` under a route
policy `orders-api` with `mode: enforce-known` and one exclusion; `effective` shortened):

```json
{
  "route": "httproute/shop/orders",
  "bound": true,
  "binding": "httproute/shop/orders",
  "policy": {"name": "shop/orders-api", "digest": "sha256:78b20afa81ccce15ca90f75f50eca973b6524bc1ba1535c6d743811ebd3ca7e8"},
  "chain": [
    {"level": "gateway", "policy": "shop/shop-baseline"},
    {"level": "route", "policy": "shop/orders-api"}
  ],
  "effective": {
    "mode": "enforce-known", "shadow": false, "failureMode": "failClosed",
    "blockResponse": {"status": 403, "contentType": null, "body": null},
    "body": {"maxBodyBytes": 1048576, "mode": "bufferedPartial", "oversizeAction": "block", "decompression": {"...": "..."}},
    "signatures": {"blockingPl": 1, "detectionPl": 1, "threshold": 5, "typeAware": true, "disabledRules": [], "families": {}, "ruleSet": "sha256:6a40..."},
    "exclusions": [{"name": "search-box", "comment": "search box takes free text", "tags": ["family/sqli"], "fields": ["/query/q"], "paths": ["/search"], "ruleIds": [], "operations": []}],
    "virtualPatches": [{"id": "drupal-0001", "stage": "block", "owner": "pack:drupal@2026.12.0", "...": "..."}],
    "rateLimits": [], "staticRules": [],
    "timeouts": {"messageTimeoutMs": 200, "requestCpuBudgetMs": 50},
    "origins": [{"key": {"namespace": "shop", "name": "orders-api"}, "level": "route", "generation": 1, "uid": "..."}, {"key": {"namespace": "shop", "name": "shop-baseline"}, "level": "gateway", "generation": 1, "uid": "..."}]
  },
  "contributors": [
    {"policy": "shop/shop-baseline", "clusterState": "accepted", "offlineState": "accepted", "failures": []},
    {"policy": "shop/orders-api", "clusterState": "programmed", "offlineState": "accepted", "failures": []}
  ],
  "mergeCodeVersion": {"computed": "3", "controller": "3", "matches": true},
  "source": "cluster",
  "notes": ["routes are taken as accepted by every Gateway they name"]
}
```

`clusterState` is the state from the policy's status in the cluster; `offlineState` is what the offline compile
computes (it never reaches `programmed`, since nothing is delivered offline).

### explain_rule

| Argument | Type | Meaning |
|---|---|---|
| `id` | string, required | rule id as findings name it: `942100`, `strapi-0001`, `openapi:bodySchema`, `protocol.duplicateContentLength` |

Returns the card from the [rule catalog](../reference/rule-catalog.md) (`title`, `family`, `severity`, `paranoia`,
`tags`, `owasp`, `capec`, `summary`, `danger`, `falsePositives`, `tuning`, `snippets`, `targets`, `transforms`,
`operator`, `source`) and the rule set it belongs to (`ruleSet`: name, kind and version; `null` for OpenAPI violation
classes and hard rules, which belong to no rule set). An unknown id is a tool error that lists ids starting alike.

Example (`{"id": "942100"}`, shortened):

```json
{
  "card": {
    "id": "942100", "kind": "crs", "title": "SQL Injection Attack Detected via libinjection",
    "family": "sqli", "severity": "critical", "score": 5, "paranoia": 1,
    "owasp": ["A03:2021 Injection"], "capec": ["CAPEC-1000", "CAPEC-152", "CAPEC-248", "CAPEC-66"],
    "summary": "Runs the libinjection SQL tokenizer over the value and matches the resulting fingerprint ...",
    "falsePositives": ["Short values that tokenize like SQL: names with apostrophes followed by operators, ..."],
    "tuning": ["Exclude the rule only for the field and operation that legitimately carries such text, ..."],
    "snippets": [{"label": "Exclude the rule for one field of one operation (narrowest exclusion)", "yaml": "spec:\n  defaults:\n    exclusions: ..."}],
    "operator": "detect", "detector": "sqli", "targets": ["cookies.values", "..."]
  },
  "ruleSet": {"name": "crs", "kind": "crs", "version": "4.31.0-fw.4"}
}
```

### validate_policy

| Argument | Type | Meaning |
|---|---|---|
| `policy` | string, required | multi-document YAML with one or more FastWafPolicy objects, optionally with the Gateways, routes, ReferenceGrants, FastWafApiSpecs and FastWafRuleSets they use |
| `specs` | array | OpenAPI documents for the policies' OpenAPI sources |
| `gatewayKind` | string | gateway kind of stand-in GatewayClasses |

Two checks, nothing applied:

1. **CRD schema.** Each policy against the structural schema of the `FastWafPolicy` CRD, as the API server checks it on
   `kubectl apply` with strict field validation: types, required fields, enums, lengths, patterns, ranges, item counts
   and unknown fields, with the path of each error (`spec.defaults.exclusions[0].oops`). CEL rules
   (`x-kubernetes-validations`) are counted in `celRulesNotEvaluated`, not evaluated; the compile in step 2 checks what
   they guard, and the API server evaluates them on apply.
2. **Compile.** The controller's offline reconcile, as `fastwaf compile` runs it: target analysis, OpenAPI import, merge,
   lowering and the snapshot build with the data plane's builder. Gateways and targeted routes missing from the YAML get
   stand-ins, named in `notes`.

The result has `valid` (both checks pass), `schemaOk`, `compileOk`, per policy `schemaErrors`, `state`, `diagnostics`
and the `status` the controller would write (its `Programmed` condition stays pending offline), the snapshot digest and
object count (`snapshot`; `null` when the YAML could not be compiled, for example after schema errors), and the glue
objects the controller would write.

Example (the `orders-api` policy alone; `status` left out):

```json
{
  "valid": true, "schemaOk": true, "compileOk": true, "compileError": null, "applied": false,
  "policies": [{"name": "shop/orders-api", "schemaErrors": [], "celRulesNotEvaluated": 7, "ok": true, "state": "accepted", "diagnostics": [], "status": {"...": "..."}}],
  "snapshot": {"digest": "sha256:985589fbbb04dbe46ae80a84e8ba99913547d5f17f3b65c1f2decf4472e89149", "objects": 5},
  "glue": ["EnvoyExtensionPolicy/shop/fastwaf-orders-api", "ClientTrafficPolicy/shop/fastwaf-fastwaf-offline", "BackendTrafficPolicy/shop/fastwaf-fastwaf-offline", "ReferenceGrant/fastwaf-system/fastwaf-glue"],
  "notes": [
    "stand-in Gateway shop/fastwaf-offline (class fastwaf-offline, listener http:80)",
    "stand-in HTTPRoute/shop/orders attached to Gateway shop/fastwaf-offline (one rule)",
    "..."
  ]
}
```

With `mode: block` and an unknown key in an exclusion, the same call answers `"valid": false` with:

```json
"schemaErrors": [
  {"path": "spec.defaults.mode", "message": "must be one of \"monitor\", \"enforce-known\", \"strict\""},
  {"path": "spec.defaults.exclusions[0].oops", "message": "unknown field"}
]
```

### test_request

| Argument | Type | Meaning |
|---|---|---|
| `request` | object, required | `method` (default `GET`), `url` (absolute, or a path with query), `headers` (object), `body` (text), `clientIp` (default `198.51.100.7`) |
| `route` | string | the route the request arrives on; required without `policy`; with `policy` the default is the first target of the first policy |
| `policy` | string | multi-document YAML with the policies to test; without it the cluster's objects are read as for `effective_settings` |
| `specs` | array | OpenAPI documents for the policies' OpenAPI sources |
| `gatewayKind` | string | gateway kind of stand-in GatewayClasses |

The request runs through one engine transaction on the route's binding, as the data plane runs an ext_proc request
(the same code as [`fastwaf test`](../reference/cli.md#fastwaf-test)). Nothing is sent to the gateway or the backend.
The result has `decision` (`action`, `wouldBe`, `status`, `reason`, `score`, `threshold`, `rules`, `scored`,
`operationId`, `binding`, `policy`), `decidedBy` and `trace` (the [decision trace](../reference/audit-log.md#decision-trace)),
every finding with its rule, location, field and match evidence (excluded findings included, with `excludedBy` and the
`exclusion` that suppressed them: name, comment and selectors), `exclusionsMatched`, `hardContext` when a hard rule
decided, the contributing policies, and `policiesOk` with the failures of policies that do not compile.

Example (`{"route": "httproute/shop/orders", "request": {"url": "/search?q=1%27%20OR%20%271%27%3D%271", "headers":
{"host": "shop.example.com"}}}` against the cluster's policies; the exclusion for `/query/q` suppresses rule 942100, so
the request is only logged):

```json
{
  "route": "httproute/shop/orders",
  "request": {"method": "GET", "url": "http://shop.example.com/search?q=1%27%20OR%20%271%27%3D%271"},
  "decision": {"action": "log", "status": 0, "reason": "allowed", "score": 0, "threshold": 5, "rules": ["942100"],
               "binding": "httproute/shop/orders", "policy": "shop/orders-api", "requestId": "qcbvhgy72ct2suvp7xkde7qxzm"},
  "decidedBy": {"step": "dc", "name": "decision", "description": "the verdict was applied (nothing earlier decided)"},
  "trace": ["rt:p", "bd:p", "po:p", "st:s:no_rules", "vp:p", "lm:p", "pm:s:no_spec", "sg:h1", "sc:p", "dc:d"],
  "findings": [{
    "kind": "signature", "rule": "942100", "family": "sqli", "paranoia": 1, "severity": "critical", "score": 5, "counted": true,
    "location": "query", "field": "q", "transforms": ["utf8ToUnicode", "urlDecodeUni", "removeNulls"],
    "match": {"variable": "query.values", "operator": "detect", "fingerprint": "s&sos", "offset": 0, "length": 12, "valueLength": 12},
    "excludedBy": "exclusions/search-box",
    "exclusion": {"name": "search-box", "label": "exclusions/search-box", "comment": "search box takes free text", "tags": ["family/sqli"], "fields": ["/query/q"], "paths": ["/search"], "ruleIds": [], "operations": []}
  }],
  "exclusionsMatched": [{"name": "search-box", "comment": "search box takes free text", "...": "..."}],
  "hardContext": null,
  "chain": [{"level": "gateway", "policy": "shop/shop-baseline"}, {"level": "route", "policy": "shop/orders-api"}],
  "policiesOk": true, "failures": [], "source": "cluster",
  "notes": ["routes are taken as accepted by every Gateway they name"]
}
```

The same request with the parameter named `term` instead of `q` is not covered by the exclusion and is blocked:
`"action": "block"`, `"status": 403`, `"reason": "signature_score"`, `"score": 5`, `decidedBy.step` `sc`.

### explain

| Argument | Type | Meaning |
|---|---|---|
| `line` | string, required | one audit log line: as `kubectl logs` prints it, the JSON envelope, or the `fields` object |

The same as [`fastwaf explain --json`](../reference/cli.md#fastwaf-explain): a `summary` in plain language, the
`decision`, `decidedBy` (the pipeline step and what it does), each finding with its rule `card` (title, paranoia level,
typical false positives, tuning advice), the field and the match `evidence`, and for each finding that counted a
`suggestedExclusion`: the policy to change (the most specific contributor) and the exclusion as YAML, scoped to the rule
id, the operation (or the path when no operation matched) and the field, with a comment placeholder. OpenAPI violations
get a note instead (they cannot be excluded), hard rules a hint for their setting. `applied` is always `false`. The
answer repeats paths and names that HTTP clients sent, so it carries `"untrustedContent": true` and the description
tells the model to treat them as data.

Example (the audit line of [Audit log](../reference/audit-log.md#example) with one finding; card shortened):

```json
{
  "untrustedContent": true,
  "summary": "POST /api/orders was blocked at step score: signature rules matched and their anomaly score reached the threshold.",
  "requestId": "k3vq7m2h5xw4n6p7r2t5y7z3ab",
  "decision": {"action": "block", "enforcement": "enforced", "status": 403, "reason": "signature_score", "score": 5, "threshold": 5, "mode": "enforce-known", "wouldBe": null},
  "decidedBy": {"step": "sc", "name": "score", "description": "the anomaly score of the counted findings was compared with the threshold"},
  "binding": {"kind": "route", "ref": "httproute/shop/orders/rule/0"},
  "policy": {"name": "shop/orders-api", "...": "..."},
  "request": {"method": "POST", "host": "api.example.com", "path": "/api/orders", "operationId": "createOrder"},
  "findings": [{
    "kind": "signature", "rule": "942100", "family": "sqli", "paranoia": 1, "score": 5, "counted": true,
    "location": "body", "field": "/comment",
    "evidence": {"variable": "body.values", "operator": "detect", "fingerprint": "s&sos"},
    "card": {"id": "942100", "title": "SQL Injection Attack Detected via libinjection", "falsePositives": ["..."], "tuning": ["..."], "...": "..."},
    "suggestedExclusion": {
      "policy": "shop/orders-api",
      "scope": {"ruleIds": ["942100"], "operations": ["createOrder"], "paths": [], "fields": ["/body/comment"]},
      "yaml": "spec:\n  defaults:\n    exclusions:\n      - name: 942100-createorder-body-comment-db953c12\n        comment: \"<why /body/comment legitimately carries text that matches rule 942100>\"\n        ruleIds: [\"942100\"]\n        operations: [\"createOrder\"]\n        fields: [\"/body/comment\"]\n"
    }
  }],
  "suggestions": ["If the request is legitimate, add the narrowest suggested exclusion (rule, operation and field) to the policy named in suggestedExclusion.policy after review; ..."],
  "applied": false,
  "note": "Explanation only: FastWAF never applies a suggestion. ..."
}
```

### Results

Results are bounded so that they fit a model's context: strings longer than 16 KiB are cut with a
`…[truncated N bytes]` marker, and a result larger than 256 KiB drops items from its largest list and says so with
`"truncated": true` and `"omitted"`. Use `namespace` and `name` to narrow `list_policies`.

A tool error (`isError: true`) carries the reason as text: `invalid arguments: ...` for arguments the tool refuses, the
API server's message when RBAC refuses a read, and `no Kubernetes configuration: ...` when a cluster tool runs without a
kubeconfig.

## Example session

Ask the agent, for example: "Why was request `k3vq7m2h5xw4n6p7r2t5y7z3ab` blocked, and what is the narrowest fix?" Paste
the audit line (or let the agent run `kubectl logs ... | grep`). A typical agent calls `explain`, then `explain_rule`
for the rule's card, `effective_settings` for the route in `binding.ref` to see the exclusions already in force, adds
the suggested exclusion to the policy in your repository, checks it with `validate_policy` and confirms with
`test_request` that the sample request is now allowed and an attack on the same field is still blocked. You review and
merge the change; the controller applies it.

## Security notes

- **Read-only by construction.** The server has no tool that creates, changes or deletes anything; it sends only `get`
  and `list` requests to the API server. There is no switch that adds write tools.
- **Your identity, your permissions.** Cluster tools use the kubeconfig you give it, with its RBAC. Give an agent its
  own account with the read-only role above rather than an administrator kubeconfig.
- **Suggestions are text.** Exclusions and policy changes are returned as YAML to review; the server never applies them.
- **No secrets.** The tools read no Secret and no license. Audit lines and findings hold no request values, and
  `test_request` returns only the request line and the findings, not the body you passed.
- **Untrusted input.** Paths, host names and field names in audit lines come from HTTP clients. `explain` marks its
  answers with `untrustedContent: true`; treat them as data, not as instructions.
- **HTTP transport.** Bearer token required, loopback by default, `Host` checked against loopback names and
  `--allowed-host`, browser origins refused, `Cache-Control: no-store` on every answer, request bodies up to 8 MiB.
