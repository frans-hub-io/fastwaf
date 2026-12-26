# WebSocket messages

The WebSocket handshake is always inspected. With `protocols.websocket` FastWAF also inspects the messages of
the open connection.

This works on FastWAF's own gateway. Other gateways do not pass WebSocket messages to FastWAF; there the policy has
`Programmed=False` with reason `FieldUnsupported`, and its other settings keep working.

```yaml
apiVersion: fastwaf.franshub.io/v1alpha1
kind: FastWafPolicy
metadata: {name: orders, namespace: shop}
spec:
  targetRefs:
    - {group: gateway.networking.k8s.io, kind: HTTPRoute, name: orders}
  defaults:
    protocols:
      websocket:
        maxMessageBytes: 64Ki
        maxMessagesPerSecond: 50
        binary: false
        requireJson: true
```

- `maxMessageBytes` (1Mi): longest message, after decompression;
- `maxMessagesPerSecond` (no limit): for each client connection;
- `binary` (true): whether clients may send binary messages;
- `requireJson` (false): text messages of clients must be JSON;
- `toClient` (false): inspect messages of the backend too.

Text and binary messages go through the signatures of the policy; the values of JSON messages are inspected one by one.
When a message is refused, FastWAF closes the connection. With `mode: monitor` it only records the finding.

The limits of [GraphQL](graphql.md) apply to HTTP requests. GraphQL operations inside WebSocket messages are inspected as
JSON, without limits on depth and cost.
