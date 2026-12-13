# First policy

A `FastWafPolicy` attaches to a Gateway, a listener, a route or a route rule. Start in `monitor` mode: the
policy inspects traffic and logs what it would block, but never blocks.

## 1. A route and a backend

```sh
kubectl apply -n shop -f - <<'YAML'
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: orders
spec:
  parentRefs:
    - name: shop-gateway
  hostnames: [shop.example.com]
  rules:
    - matches:
        - path: {type: PathPrefix, value: /api}
      backendRefs:
        - name: orders
          port: 8080
YAML
```

## 2. A baseline policy on the Gateway

```sh
kubectl apply -f - <<'YAML'
apiVersion: fastwaf.franshub.io/v1alpha1
kind: FastWafPolicy
metadata:
  name: shop-baseline
  namespace: shop
spec:
  targetRefs:
    - group: gateway.networking.k8s.io
      kind: Gateway
      name: shop-gateway
  defaults:
    mode: monitor
YAML
kubectl -n shop get fastwafpolicies
```

The controller:

1. validates the policy and compiles it,
2. writes the gateway glue next to the policy (for Envoy Gateway an `EnvoyExtensionPolicy`, plus a
   `ClientTrafficPolicy` and a `BackendTrafficPolicy` on the Gateway), see [Envoy Gateway](../gateways/envoy-gateway.md),
3. pushes a snapshot to every data-plane pod,
4. reports `Accepted` and `fastwaf.franshub.io/Programmed` in `status.ancestors`.

```sh
kubectl -n shop get fastwafpolicy shop-baseline -o jsonpath='{range .status.ancestors[*].conditions[*]}{.type}={.status} ({.reason}){"\n"}{end}'
```

Wait until `fastwaf.franshub.io/Programmed=True`. If it is not, see [Conditions and reasons](../reference/conditions.md).

## 3. Add the API specification

Store the OpenAPI document in a ConfigMap (at most 1 MiB; use `binaryData` with gzip for larger ones, or the
`file` source for very large documents: a file under `/etc/fastwaf/specs/<policy namespace>/`, mounted with
`controller.specVolumes`) and reference it:

```sh
kubectl -n shop create configmap orders-openapi --from-file=openapi.yaml=./openapi.yaml
kubectl apply -f - <<'YAML'
apiVersion: fastwaf.franshub.io/v1alpha1
kind: FastWafPolicy
metadata:
  name: orders-api
  namespace: shop
spec:
  targetRefs:
    - group: gateway.networking.k8s.io
      kind: HTTPRoute
      name: orders
  defaults:
    mode: monitor
    openapi:
      sources:
        - name: orders
          configMapRef: {name: orders-openapi, key: openapi.yaml}
          basePath: /api
    signatures:
      detectionParanoia: 2
      blockingParanoia: 1
YAML
```

The status reports what was imported: `status.openapi[]` has the digest, version, number of operations and
warnings per source.

## 4. Watch, then enforce

Run in `monitor` mode while real traffic flows. The audit log (one JSON line per non-allow decision) shows
what would be blocked, with `decision.wouldBe: "block"`:

```sh
kubectl -n fastwaf-system logs deployment/fastwaf-dataplane | grep '"target":"audit"'
```

Deal with false positives using [exclusions](../operations/tuning-exclusions.md). When the log is quiet for
your normal traffic, change `mode` to `enforce-known`:

```sh
kubectl -n shop patch fastwafpolicy orders-api --type merge -p '{"spec":{"defaults":{"mode":"enforce-known"}}}'
```

The three modes are explained in [Positive model](../concepts/positive-model.md).

Next: [verify a block](verify-block.md).
