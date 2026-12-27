# API discovery

`apiDiscovery` records which endpoints a route really has: paths, methods, parameters, body members with their types,
statuses and the kind of credentials. `fastwaf apis` lists them and writes a draft of an OpenAPI document, which you can
review and then [enforce](../concepts/positive-model.md). Nothing is refused by it.

```yaml
apiVersion: fastwaf.franshub.io/v1alpha1
kind: FastWafPolicy
metadata: {name: shop, namespace: shop}
spec:
  targetRefs:
    - {group: gateway.networking.k8s.io, kind: HTTPRoute, name: shop}
  defaults:
    apiDiscovery: {}
```

It needs a gateway that passes responses to FastWAF: FastWAF's own gateway, Envoy Gateway, kgateway or Istio.

## List the endpoints

```sh
fastwaf apis --route httproute/shop/
```

```text
METHOD  PATH                REQUESTS  STATUSES       CREDENTIALS         SPEC  LAST SEEN         ROUTE
GET     /api/orders         1204      200:1204       bearer:1204         yes   2026-12-27 12:03  httproute/shop/shop
GET     /api/orders/{id}    377       200:350,404:27 bearer:377          yes   2026-12-27 12:03  httproute/shop/shop
GET     /api/export         3         200:3          none:3              no    2026-12-27 09:41  httproute/shop/shop
```

- `SPEC` tells whether the OpenAPI documents of the policy describe the endpoint; `-` when the policy has none.
- `CREDENTIALS` tells what the requests carried: `bearer`, `basic`, `authorization` (another scheme), `apiKey`, `cookie`
  or `none`. It does not tell whether the backend checks them.
- `--undocumented` shows only endpoints that are missing from the documents, `--open` only those that answered a request
  without credentials.

Numbers, dates, UUIDs, hashes and similar segments of a path are shown as `{id}`. A place with more than 32 different
names becomes `{name}`. An address that only ever answered 404, 405 or 501 is not an endpoint, so scanners do not fill
the list. `HEAD`, `OPTIONS` and refused requests are not recorded.

## Draft an OpenAPI document

```sh
fastwaf apis --route httproute/shop/shop -o openapi > shop.openapi.json
```

Types, formats and required members come from requests that the backend answered with a status below 400. The draft
describes what was seen, not what is allowed: remove endpoints that should not exist, and add rare ones, limits and
patterns. Then use it in the policy in monitor mode first.

## How long it is kept

The pods keep the list in memory, and it is lost when they restart. To collect over a longer time, save it now and then
and add the files up:

```sh
fastwaf apis -o json > monday.json
fastwaf apis --add monday.json --add tuesday.json --offline -o openapi --route httproute/shop/shop
```

Save the list of one pod only once between its restarts, or its requests count twice; the endpoints stay right.

## What is recorded

Names, types and counts, never a value of a parameter, a header or a body. Path segments and member names that look like
data, such as an e-mail address, are not kept. A short word in a path is kept until its place has more than 32 of them, so
do not turn discovery on for a route that has personal names in its paths. The size is limited; when a pod has no room
for more endpoints, `fastwaf apis` says how many requests are missing.

Whoever may [watch traffic](../operations/watch.md#who-may-watch) may also read the list.
