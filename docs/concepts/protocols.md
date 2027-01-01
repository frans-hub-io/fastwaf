# WebSocket, HTTP/2 and HTTP/3

## HTTP versions

FastWAF inspects what the gateway hands to it, so the client-facing protocol does not matter. HTTP/1.1, HTTP/2 and
HTTP/3 requests are all decided the same way.
Gateway limits: on Traefik 3.7 HTTP/3 does not work with body-inspecting policies (see
[Traefik](../gateways/traefik.md)); Envoy Gateway serves HTTP/3 through a `ClientTrafficPolicy` with `http3`, which you
write yourself: FastWAF then writes no `ClientTrafficPolicy` of its own for that Gateway, so copy its
`connection.bufferLimit` and `headers` settings into yours (the policy status warns with `glue.userPolicyPresent`).

- Whether a request has a body comes from the gateway's end-of-stream flag, not from `Content-Length` or
  `Transfer-Encoding`. HTTP/2 and HTTP/3 bodies without a length are inspected.
- Pseudo-headers (`:authority`) are mapped to `host` for rules. A request with both `host` and `:authority`
  that differ is a protocol violation.
- A gRPC call is a request of a `GRPCRoute` with the content type `application/grpc`. On Envoy Gateway, Istio and
  kgateway its body is not held back at the gateway, so long-lived and server-first streams work: when no plugin decodes
  the messages, only the headers go to FastWAF; when one does, each part of the body goes on as soon as it is inspected. Any other body on a `GRPCRoute`, and a gRPC content type on an `HTTPRoute`, is inspected as usual.
  On kgateway this needs a policy that targets only `GRPCRoute` objects.
- gRPC over HTTP/2 passes through the same pipeline. `GRPCRoute` targets are supported by the policy API; see the
  [gateway pages](../gateways/index.md) for what each gateway supports.
- Without [gRPC inspection](../guides/grpc.md) the messages of a gRPC call are not checked against a descriptor, and on the
  gateways named above they do not reach FastWAF. What applies then is the path (`/<package>.<Service>/<Method>`), the
  headers and metadata, static rules, limits and rate limits: deny or allow methods with static rules on the path.
- On an `HTTPRoute` the gRPC content types are types without a parser: with the built-in list of allowed types the
  request gets the finding `body.contentTypeNotAllowed` (score 3), and the body is inspected as any other
  ([pipeline](pipeline.md)): as JSON or text when it is that, and string by string when it is a Protocol Buffers message.
  If clients call gRPC services through an `HTTPRoute`, use a `GRPCRoute`, or list the types in
  `bodyLimits.allowedContentTypes`: then only the strings of the messages are inspected, which are less often taken for an
  attack.
- The gateway terminates TLS. FastWAF sees decrypted requests; the traffic between gateway and data plane is
  inside the cluster, limited by NetworkPolicy and, when enabled, protected with mutual TLS
  ([TLS between the gateway and the data plane](../operations/gateway-tls.md)).

## Request bodies

| Body mode | Behaviour |
|---|---|
| `BufferedPartial` (default) | the gateway buffers up to a limit and sends the buffered part; the gateway buffer is sized from `maxBodyBytes` by the generated glue |
| `streamed` | chunks are sent as they arrive; earlier chunks reach the backend before a later chunk is judged. Supported only where the gateway supports it |

If the delivered body is partial (larger than `maxBodyBytes`), the policy's `oversizeAction` applies: `Block`
(default, 413) or `AllowUninspected` (the request passes uninspected and the decision is logged; the policy must
carry a comment explaining why). Without such a rule, a large request could hide a payload in its tail.

A gateway can also deliver a body below `maxBodyBytes` without its end: when the HTTP/2 or HTTP/3 request ends
with trailers (the gateway does not forward them), or when its own buffer is smaller than `maxBodyBytes` (an
Istio `maxRequestBytes` below the limit, for example). FastWAF then inspects what it received first, as a body:
when `content-length` equals the bytes received the body is complete and is decided normally; otherwise a block
found in the received part blocks the request, a JSON document or multipart stream cut short is not a
`parse_error`, and only a request that is not blocked gets the `oversizeAction` (`body.partial`). With
`AllowUninspected`, only the part FastWAF did not receive goes uninspected. A request with trailers and no
`content-length` therefore gets 413 with the default `Block`.

Compressed request bodies are handled by `bodyLimits.decompression`: `Decompress` (with `maxBytes` and
`maxRatio` limits), `Block`, or `PassThrough`.

## WebSocket

The WebSocket **handshake** is a normal HTTP request. It goes through the full header pipeline: path, query,
headers, and limits. After the handshake succeeds, the data plane tells
the gateway to stop sending the body (`mode_override`), so frames after `101 Switching Protocols` never reach
FastWAF and the connection is not broken by body buffering.

- Only a `GET` (or HTTP/2 extended `CONNECT`) handshake without a body announced (`content-length` absent or `0`,
  no `transfer-encoding`) skips the body. Any other request with an upgrade header has its body inspected as usual.
- The generated glue enables processing-mode override on every gateway where FastWAF generates `ext_proc`
  configuration.
- Frames are not inspected in 0.1. Inspecting WebSocket frames needs a streamed mode and frame unmasking and is
  not part of this release.
- If a gateway cannot honour the override, a route that carries WebSocket traffic would break, so the controller
  reports `GatewayUnsupported` for it rather than create a broken connection.

**Origin checks.** A static rule matches a header with `Exact` or `RegularExpression` (the regular expression must
match the whole value and has no look-around), and a rule applies when all its conditions hold. There is no negated
match, so an allowlist of origins ("deny every `Origin` except these") cannot be written as static rules in 0.1. What
you can write is a **deny** rule for origins you know to be unwanted, for example an `Origin` header with the regular
expression `https?://([^/]*\.)?bad\.example\.com(:[0-9]+)?`. Enforce an allowlist of origins where the gateway or
the application can express it, for example in the WebSocket server's handshake handler or in the gateway's own
header-matching features, and use FastWAF for the rest of the handshake.

## Server-Sent Events and long-lived responses

Response phases are off unless an effective policy needs response processing ([`responseInspection` or
`ddosProtection`](../guides/response-inspection.md)), so streaming responses are not buffered or delayed by
FastWAF. For server-sent events use `responseInspection.bodyMode: streamed`: FastWAF then passes each part on after its
inspection.
