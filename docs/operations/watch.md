# Watch traffic live

`fastwaf watch` prints requests as they are decided, from every pod that inspects traffic: the data plane and the proxies
of [FastWAF's own gateway](../gateway/index.md). Allowed requests are shown too, although they are not in the audit log.
It is part of Community.
The [console](console.md) of Enterprise shows the same on a page.

```sh
fastwaf watch
```

```text
12:03:04.120 allow      192.0.2.7 GET shop.example.com/api/orders route=httproute/shop/orders/rule/0 policy=shop/base 210us id=k3vq7m2h5xw4n6p7r2t5y7z3ab
12:03:04.355 block 403  192.0.2.9 GET shop.example.com/api/orders signature_score score=10 rules=942100,942190 route=httproute/shop/orders/rule/0 policy=shop/base 390us id=q8d2m4x6c7v3b5n7k2j4h6g3fa
```

Lines of FastWAF's own gateway show more, because it also answers the client:

```text
12:03:04.131 answer 200 192.0.2.7 GET shop.example.com/api/orders route=httproute/shop/orders/rule/0 id=k3vq7m2h5xw4n6p7r2t5y7z3ab
12:03:05.007 block 404  192.0.2.9 GET old.example.com/ no_route
12:03:05.420 block 400  192.0.2.9 - - white space before the colon
12:03:06.018 allow      192.0.2.7 tls listener=db forwarded route=tlsroute/shop/db
12:03:06.250 block      192.0.2.8 publish listener=mqtt plant/1/cmd deny route=tcproute/plant/broker
```

- `answer` is the status the client got, with the id of the request it belongs to. A blocked request has no such line,
  its status is in the `block` line.
- A request that ends before the inspection, such as a malformed one or one without a route, has a `block` line with the
  reason and no id.
- TCP and TLS connections and UDP sessions have a line when they are forwarded or refused, and MQTT a line per
  operation. Their contents are not shown.

The id at the end of a line is the request id. The client of a blocked request gets the same id in the response, and it
finds the event in the [audit log](../reference/audit-log.md); [`fastwaf explain`](../reference/cli.md#fastwaf-explain)
explains that event.

## Filters

```sh
fastwaf watch --action block
fastwaf watch --route httproute/shop/ --action allow,log
fastwaf watch --host shop.example.com --path /api/ --client 192.0.2.9
fastwaf watch --country PL,ZZ
fastwaf watch --request-id q8d2m4x6c7v3b5n7k2j4h6g3fa
fastwaf watch -o json | jq 'select(.wafMicros > 1000)'
```

`--country` needs a [country database](../guides/geo.md); `ZZ` stands for clients whose country is unknown.

The pods apply the filters, so a narrow filter also works on a busy cluster. A pod sends at most 1000
events per second to one watcher. What does not fit, or what the connection cannot carry, is skipped, and a line says how
many. Requests never wait for a watcher.

## Who may watch

The command uses your kubeconfig and needs two permissions in the namespace FastWAF is installed in:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: fastwaf-watch
  namespace: fastwaf-system
rules:
  - apiGroups: [""]
    resources: [pods]
    verbs: [list]
  - apiGroups: [""]
    resources: [pods/portforward]
    verbs: [create, get]
```

It connects like `kubectl port-forward`. The live view listens only inside the pod, on `127.0.0.1:9091`, so other pods
cannot reach it and no NetworkPolicy changes. `pods/portforward` covers every port of the pods in the namespace; give it
to people who may also read the audit log. One pod serves up to four watchers; each console replica that somebody
watches on counts as one.

## What is shown

An event of a request holds the time, request id, client address, method, host, path without the query, route, policy, decision,
reason, score, rule ids and inspection time. It never holds query values, headers, cookies or bodies.

An MQTT event holds the topic.

With another gateway in front of the data plane, only that gateway knows some things, and its access log shows them:
requests it answers without asking FastWAF, requests on routes without a FastWAF policy, and the status of the
backend's answer.
