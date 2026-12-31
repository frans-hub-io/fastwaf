# Specs, rule sets and installation

Besides [`FastWafPolicy`](fastwafpolicy.md), FastWAF is configured with three kinds of the API group
`fastwaf.franshub.io/v1beta1`:

| Kind | Scope | Holds | Used by |
|---|---|---|---|
| [`FastWafApiSpec`](#fastwafapispec) | namespace | one OpenAPI document, GraphQL schema or protobuf descriptor set | `openapi.sources[].apiSpecRef`, `protocols.graphql.schemaRef`, `protocols.grpc.descriptorSetRef` |
| [`FastWafRuleSet`](#fastwafruleset) | namespace | custom signatures, a CVE rule pack or address lists | `signatures.ruleSetRefs`, `virtualPatchRefs`, `ipReputation.ruleSetRefs` |
| [`FastWafInstallation`](#fastwafinstallation) | cluster, one object | settings of the installation | the controller and the data plane |

`fastwaf crd` prints the CRDs, and `kubectl explain fastwafrulesets.spec` shows every field.

## References between namespaces

`apiSpecRef`, `ruleSetRefs[]` and `virtualPatchRefs[]` are `{name, namespace}`. Without `namespace` the object is in the
namespace of the policy. An object in another namespace needs a `ReferenceGrant` there:

```yaml
apiVersion: gateway.networking.k8s.io/v1beta1
kind: ReferenceGrant
metadata:
  name: shared-specs
  namespace: api-catalog
spec:
  from:
    - group: fastwaf.franshub.io
      kind: FastWafPolicy
      namespace: shop
  to:
    - group: fastwaf.franshub.io
      kind: FastWafApiSpec
```

A reference that does not work sets `fastwaf.franshub.io/ResolvedRefs=False` on the policy with the reason `RefNotFound`,
`RefNotPermitted` or `SpecInvalid`, and the message names the object. A policy that was served before keeps protecting with
the last good documents, also after a restart of the controller.

## FastWafApiSpec

```yaml
apiVersion: fastwaf.franshub.io/v1beta1
kind: FastWafApiSpec
metadata:
  name: orders
  namespace: shop
spec:
  document: |
    openapi: 3.1.0
    info: {title: orders, version: "1"}
    paths:
      /orders:
        get:
          responses: {"200": {description: ok}}
```

Exactly one of these fields is set:

| Field | Meaning |
|---|---|
| `document` | the document (Swagger 2.0, OpenAPI 3.0 or 3.1) as YAML or JSON text, up to 1 MiB |
| `gzip` | the document compressed with gzip and encoded as base64, up to 1.4 million characters; the decompressed size is limited by `sources.maxSpecBytes` (8 MiB) |

Kubernetes stores objects up to about 1.5 MiB, and client-side `kubectl apply` only up to about 256 KiB, so apply documents
with `--server-side`. For a larger document use `gzip`:

```sh
kubectl apply --server-side -f - <<YAML
apiVersion: fastwaf.franshub.io/v1beta1
kind: FastWafApiSpec
metadata: {name: orders, namespace: shop}
spec:
  gzip: $(gzip -9c openapi.yaml | base64 | tr -d '\n')
YAML
```

The condition `Accepted` in the status says whether the document parsed. A policy uses the document with
`openapi.sources[]: {name: orders, apiSpecRef: {name: orders}}`; an optional `sha256` pins it.

### Other document types

`type` says what the object holds; the default is `OpenAPI`.

| `type` | Content | Used by |
|---|---|---|
| `OpenAPI` | an OpenAPI or Swagger document | `openapi.sources[].apiSpecRef` |
| `GraphQLSchema` | a GraphQL schema in SDL | `protocols.graphql.schemaRef`, see [GraphQL](../guides/graphql.md) |
| `ProtobufDescriptorSet` | a compiled `FileDescriptorSet`, only in `gzip` | `protocols.grpc.descriptorSetRef`, see [gRPC messages](../guides/grpc.md) |

## FastWafRuleSet

```yaml
apiVersion: fastwaf.franshub.io/v1beta1
kind: FastWafRuleSet
metadata:
  name: shop-rules
  namespace: shop
spec:
  type: Signatures
  action: Log
  rules:
    - id: shop-0001
      family: custom
      paranoia: 1
      severity: critical
      targets: [body.names]
      transforms: [lowercase]
      match: {contains: "__proto__"}
```

| Field | Meaning |
|---|---|
| `type` | `Signatures`: scored rules for `signatures.ruleSetRefs`. `VirtualPatches`: a CVE rule pack for `virtualPatchRefs`, one match blocks |
| `action` | `Block` (default) or `Log`: matches are reported and never change the decision |
| `version` | shown in statuses and audit events; required for a CVE rule pack |
| `product` | the protected product; required for a CVE rule pack and only used there |
| `rules` | 1 to 1000 rules in the [native rule format](rule-format.md) |

In a CVE rule pack every rule id starts with the name of the object and a dash. The controller loads and compiles the
rules and reports the result in the condition `Accepted`; `status.rules` is the number of rules. The message of the
condition names the rules with `engine: backtrack`, whose patterns can take much longer on some inputs.

A CVE rule pack in the FastWAF namespace with the label `fastwaf.franshub.io/default-pack: "true"` applies to every policy.
The controller installs the shipped packs this way; see [CVE rule packs](../concepts/cve-packs.md).

### Address lists

A rule set of type `IPReputation` has `addresses` instead of `rules`: IPv4 and IPv6 addresses and networks by category.
See [IP reputation](../guides/ip-reputation.md).

```yaml
apiVersion: fastwaf.franshub.io/v1beta1
kind: FastWafRuleSet
metadata: {name: scanners, namespace: shop}
spec:
  type: IPReputation
  addresses:
    scanner: [198.51.100.0/25, "2001:db8:10::/48"]
```

## FastWafInstallation

The object is cluster-scoped and must be named `default`. The Helm values are the defaults, and each field set here
replaces its Helm value without a restart. Without the object the Helm values apply.

```yaml
apiVersion: fastwaf.franshub.io/v1beta1
kind: FastWafInstallation
metadata:
  name: default
spec:
  integrations:
    traefik: Disabled
  unmapped:
    action: Baseline
  engine:
    queueTimeout: 100ms
  audit:
    stdout: true
  clientAddress:
    default:
      trustedProxies: [203.0.113.0/24]
```

| Field | Meaning |
|---|---|
| `integrations.envoyGateway`, `kgateway`, `istio`, `traefik` | `auto`, `enabled` or `disabled` |
| `traefik.routeAttachment` | `manual` or `patch`; `patch` needs `controller.allowRoutePatch` in the Helm values |
| `istio.rootNamespace` | the root namespace of the Istio mesh |
| `unmapped.action` | what happens to requests without a policy: `Baseline`, `FailClosed` or `Allow` |
| `tenancy.maxTenantBodyBytes` | the largest body limit a route policy can ask for |
| `engine.queueTimeoutMillis`, `wallCeilingMillis` | how long an evaluation may wait and run |
| `audit.stdout`, `payloadEnvelopes` | the audit log on standard output, and encrypted payloads in it |
| `clientAddress.default`, `clientAddress.gateways.<kind>` | how the [client address](../concepts/client-ip.md) is found, per gateway kind |
| `clientAddress.istioGateways[]` | the same for one Istio Gateway: `namespace`, `name` and `rule`; replaces the rule of the kind; at most 64 |

What changes the deployment stays in the Helm values: images, replicas, RBAC, the namespace list, TLS, addresses, the log
format, OTLP, limits tied to pod resources and the restrictions on remote sources. An integration that the Helm values turn
off cannot be enabled here, because the controller has no permissions for it.

`status.settings` lists every setting with its value and its source (`crd` or `helm`), and the status shows the edition and
the license:

```sh
kubectl get fastwafinstallation default -o jsonpath='{range .status.settings[*]}{.name}={.value} ({.source}){"\n"}{end}'
```

An object that cannot be applied gets `Accepted=False` with the field and the reason. The last good settings stay in force,
and policies go on updating.

Only a platform administrator should be able to write this object. No role in the chart grants write access to it.
