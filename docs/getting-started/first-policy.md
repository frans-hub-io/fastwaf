# First policy

A `FastWafPolicy` attaches to a Gateway, a listener, a route or a route rule. Start in `monitor` mode: the
policy inspects traffic and logs what it would block, but never blocks.

## 1. A route and a backend

The backend is a small test server (`agnhost netexec`) that answers every path with `200`; replace it with your own
service later.

```sh
kubectl apply -n shop -f - <<'YAML'
apiVersion: apps/v1
kind: Deployment
metadata:
  name: orders
spec:
  replicas: 1
  selector:
    matchLabels: {app: orders}
  template:
    metadata:
      labels: {app: orders}
    spec:
      containers:
        - name: orders
          image: registry.k8s.io/e2e-test-images/agnhost:2.61
          args: ["netexec", "--http-port=8080"]
          ports:
            - containerPort: 8080
---
apiVersion: v1
kind: Service
metadata:
  name: orders
spec:
  selector: {app: orders}
  ports:
    - port: 8080
      targetPort: 8080
---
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
kubectl -n shop rollout status deployment/orders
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

Save the specification of the orders API as `openapi.yaml`. The paths are relative to the route's `/api` prefix
(`basePath` below):

```sh
cat > openapi.yaml <<'YAML'
openapi: 3.1.0
info:
  title: Orders
  version: 1.0.0
paths:
  /orders:
    get:
      operationId: listOrders
      parameters:
        - name: id
          in: query
          required: false
          schema:
            type: integer
      responses:
        "200":
          description: Orders
    post:
      operationId: createOrder
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              additionalProperties: false
              required: [item, quantity]
              properties:
                item:
                  type: string
                  maxLength: 64
                quantity:
                  type: integer
                  minimum: 1
                notes:
                  type: string
                  maxLength: 2000
      responses:
        "201":
          description: Created
YAML
```

Store the OpenAPI document in a [`FastWafApiSpec`](../reference/configuration-objects.md#fastwafapispec) (text up to
1 MiB, or gzip for larger ones; the `file` source is for very large documents: a file under
`/etc/fastwaf/specs/<policy namespace>/`, mounted with `controller.specVolumes`) and reference it:

```sh
{ cat <<'YAML'; sed 's/^/    /' openapi.yaml; } | kubectl apply --server-side -f -
apiVersion: fastwaf.franshub.io/v1alpha1
kind: FastWafApiSpec
metadata:
  name: orders-openapi
  namespace: shop
spec:
  document: |
YAML
kubectl -n shop get fastwafapispec orders-openapi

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
          apiSpecRef: {name: orders-openapi}
          basePath: /api
    signatures:
      detectionParanoia: 2
      blockingParanoia: 1
YAML
```

```sh
kubectl -n shop get fastwafpolicy orders-api -o jsonpath='{range .status.ancestors[*].conditions[*]}{.type}={.status} ({.reason}){"\n"}{end}'
kubectl -n shop get fastwafpolicy orders-api -o jsonpath='{.status.openapi}{"\n"}'
```

The status reports what was imported: `status.openapi[]` has the digest, version, number of operations and
warnings per source.

## 4. Watch, then enforce

Run in `monitor` mode while real traffic flows. The audit log (one JSON line per non-allow decision) shows
what would be blocked, with `decision.wouldBe: "block"`:

```sh
kubectl -n fastwaf-system logs -l app.kubernetes.io/component=dataplane --tail=-1 --prefix | grep '"target":"audit"'
```

The selector reads every data-plane pod; `kubectl logs deployment/...` would read only one of them.

Deal with false positives using [exclusions](../operations/tuning-exclusions.md). When the log is quiet for
your normal traffic, change `mode` to `enforce-known`:

```sh
kubectl -n shop patch fastwafpolicy orders-api --type merge -p '{"spec":{"defaults":{"mode":"enforce-known"}}}'
```

The three modes are explained in [Positive model](../concepts/positive-model.md).

Next: [verify a block](verify-block.md).
