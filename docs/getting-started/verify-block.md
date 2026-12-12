# Verify a block

This page sends a request that the policy must block and follows its request id through the system.
Use a policy in `enforce-known` or `strict` mode (in `monitor` mode nothing is blocked).

## Send an attack

Find the address of the Gateway:

```sh
kubectl -n shop get gateway shop-gateway -o jsonpath='{.status.addresses[0].value}'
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
kubectl -n fastwaf-system logs deployment/fastwaf-dataplane | grep 4f1c2e9a-7b3d-4e8f-9a21-6c5d0b7e3f18
```

The audit event holds the policy, the decision (`action`, `reason`, `score`, `threshold`) and the findings
(rule id, family, location, field name), never the values of the request. See [Audit log](../reference/audit-log.md).
With several data-plane replicas, search the logs of all of them (a log aggregator is the practical way).

## Check the metrics

```sh
kubectl -n fastwaf-system port-forward deployment/fastwaf-dataplane 9090:9090 &
curl -s localhost:9090/metrics | grep '^fastwaf_requests_total'
```

`fastwaf_requests_total{action="block",reason="signature_score",...}` increases with every block.

## If nothing is blocked

| Symptom | Check |
|---|---|
| Policy mode is `monitor` | `kubectl get fastwafpolicy -n shop` shows the mode column |
| `Programmed` is not `True` | [Conditions and reasons](../reference/conditions.md) |
| Policy does not reach the route | the policy must target the Gateway, or the route that the request matches |
| The request never reaches the data plane | NetworkPolicy peers in `networkPolicy.gatewaySelectors`, and the [gateway page](../gateways/index.md) |
| Requests are counted as `unmapped` | the route is not bound to a policy yet; `fastwaf_unmapped_requests_total` |
