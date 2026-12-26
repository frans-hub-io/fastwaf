# gRPC messages

With the protobuf descriptors of your services FastWAF decodes gRPC, gRPC-Web and Connect messages and inspects every
field.

```yaml
apiVersion: fastwaf.franshub.io/v1alpha1
kind: FastWafPolicy
metadata: {name: stock, namespace: shop}
spec:
  targetRefs:
    - {group: gateway.networking.k8s.io, kind: GRPCRoute, name: stock}
  defaults:
    protocols:
      grpc:
        descriptorSetRef: {name: stock-grpc}
        maxMessageBytes: 1Mi
        unknownMethod: block
---
apiVersion: fastwaf.franshub.io/v1alpha1
kind: FastWafApiSpec
metadata: {name: stock-grpc, namespace: shop}
spec:
  type: protobufDescriptorSet
  gzip: H4sIAAAAAAACA+NayMjFXVySn5ytV1CUX5IvxAHhlBkqyXBxuaeWBKUWlqYWlwjxcTFlpkgwKjBqcAYBWUo6XCyeJam56OJCIlysyfmleSUSTEAh1iAIx8iEizUYZK6QNhcz0FAhET2YNXoIO6T4EKIgs5PYwE4yBgBZvPtOpAAAAA==
```

## Make the descriptor set

```bash
protoc --include_imports --descriptor_set_out=stock.pb stock.proto
gzip -c stock.pb | base64 -w0
```

Put the output into `gzip`. The policy checks the descriptors: when they do not load, the policy reports the error and
keeps its last valid version in force.

## Settings

- `maxDepth` (32), `maxMessageBytes` (4Mi, as sent and decompressed), `maxMessages` per request (no limit) and
  `maxFields` per message (100000): a message over a limit is refused;
- `unknownMethod`: a method that the descriptors do not have, `log` (default) or `block`;
- `unknownField`: a field that the message type does not have, `log` (default) or `block`.

Messages may be protobuf or JSON (`application/grpc+json`, Connect with JSON); a Connect `GET` request is read from its
URL. A framed message in another codec is refused. The decompressed messages of one request, or of one part of a stream,
may take 32 MiB together, or four times `maxMessageBytes` if that is more.

Set `bodyLimits.bodyMode: streamed` for methods with long client streams, so that the gateway does not wait for the end
of the request.
