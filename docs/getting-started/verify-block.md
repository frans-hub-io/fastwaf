# Verify a block

This page sends a request that the policy must block and follows its request id through the system.
Use a policy in `enforce-known` or `strict` mode (in `monitor` mode nothing is blocked).

## Send an attack

Find the address of the Gateway:

```sh
kubectl -n shop get gateway shop-gateway -o jsonpath='{.status.addresses[0].value}'
```

!!! note "No LoadBalancer (kind, minikube, bare metal)"
    Without a LoadBalancer implementation the Gateway gets no address: the command prints nothing, the Gateway
    reports `Programmed=False` with reason `AddressNotAssigned` and its Service stays `<pending>`. Traffic still
    works through the Envoy Service. Forward a local port to it and use `localhost:8080` as `<gateway-address>`:

    ```sh
    SVC=$(kubectl -n envoy-gateway-system get svc \
      -l gateway.envoyproxy.io/owning-gateway-name=shop-gateway,gateway.envoyproxy.io/owning-gateway-namespace=shop \
      -o jsonpath='{.items[0].metadata.name}')
    kubectl -n envoy-gateway-system port-forward "svc/${SVC}" 8080:80 &
    ```

Send a request with a SQL injection pattern in a query parameter:

```sh
curl -i -H 'Host: shop.example.com' -H 'Accept: application/json' \
  "http://<gateway-address>/api/orders?id=1%20union%20select%20password%20from%20users--"
```

A blocked request returns a 4xx response with a problem document:

```
HTTP/1.1 403 Forbidden
content-type: application/problem+json
cache-control: no-store
x-request-id: 4f1c2e9a-7b3d-4e8f-9a21-6c5d0b7e3f18

{"type":"about:blank","title":"Forbidden","status":403,"requestId":"4f1c2e9a-7b3d-4e8f-9a21-6c5d0b7e3f18"}
```

The response names neither the rule nor the product. Browsers (`Accept: text/html`) get a minimal HTML page with the
same request id. See [Request id](../concepts/request-id.md).

A normal request still reaches the backend:

```sh
curl -i -H 'Host: shop.example.com' "http://<gateway-address>/api/orders?id=1"
```

## Find the reason

The request id in the response is the search key in the audit log:

```sh
kubectl -n fastwaf-system logs -l app.kubernetes.io/component=dataplane --tail=-1 --prefix \
  | grep 4f1c2e9a-7b3d-4e8f-9a21-6c5d0b7e3f18
```

The audit event holds the policy, the decision (`action`, `reason`, `score`, `threshold`) and the findings
(rule id, family, location, field name), never the values of the request. See [Audit log](../reference/audit-log.md).
The label selector reads the logs of every data-plane pod (the request may have been decided by any of them);
`--prefix` shows which one. In production a log aggregator is the practical way, see
[Find a request](../operations/observability.md#find-a-request).

## Check the metrics

```sh
kubectl -n fastwaf-system port-forward deployment/fastwaf-dataplane 9090:9090 &
sleep 3
curl -s localhost:9090/metrics | grep '^fastwaf_requests_total'
```

The port-forward reaches one data-plane pod, and each pod counts only the requests it decided. With several replicas the
block may have been counted by another pod: forward to each pod in turn
(`kubectl -n fastwaf-system get pods -l app.kubernetes.io/component=dataplane`, then `port-forward pod/<name> 9090:9090`),
or query Prometheus with `sum by (action, reason) (fastwaf_requests_total)`.

`fastwaf_requests_total{action="block",...}` increases with every block. For a scored block the `reason` label comes
from the highest-scoring finding that counted (the first one on a tie): `signature_score` for a signature rule,
`openapi_violation` for a positive-model violation. With the `orders` specification from [First policy](first-policy.md)
the request above is `openapi_violation`: `id` must be an integer, and that violation and the SQL injection signatures
score 5 each, the violation first. Hard decisions have their own [reasons](../concepts/pipeline.md#reasons). The audit
event has the same value in `decision.reason`.

## If nothing is blocked

| Symptom | Check |
|---|---|
| Policy mode is `monitor` | `kubectl get fastwafpolicy -n shop` shows the mode column |
| `Programmed` is not `True` | [Conditions and reasons](../reference/conditions.md) |
| Policy does not reach the route | the policy must target the Gateway, or the route that the request matches |
| The request never reaches the data plane | NetworkPolicy peers in `networkPolicy.gatewaySelectors`, and the [gateway page](../gateways/index.md) |
| Requests are counted as `unmapped` | the route is not bound to a policy yet; `fastwaf_unmapped_requests_total` |
