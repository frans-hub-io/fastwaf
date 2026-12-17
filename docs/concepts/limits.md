# What FastWAF does not inspect

FastWAF 0.1 is a request-side, layer-7 firewall. This page lists what it does not look at, so that you can cover
those parts another way. Items marked "later release" are planned and not in 0.1.

| Not inspected | What happens instead | See |
|---|---|---|
| **gRPC message bodies** | Protobuf messages are not decoded, so signatures and the positive model see no message fields. The path (`/<package>.<Service>/<Method>`), headers and metadata, static rules, limits and rate limits apply. gRPC with descriptors is a later Enterprise release. Envoy Gateway `GRPCRoute` and Istio route-level targets are not supported yet | [Protocols](protocols.md#http-versions) |
| **WebSocket frames** after the handshake | The handshake is inspected as a normal HTTP request; after `101 Switching Protocols` the gateway stops sending data to FastWAF | [Protocols](protocols.md#websocket) |
| **GraphQL** semantics | A GraphQL request is an ordinary JSON body, scanned by signatures and limits. No schema, depth or cost analysis (later Enterprise release) | [Editions](../editions.md) |
| **Response bodies and headers** | Requests only. Response validation, data-leak protection and masking, and the CRS response-side rules are a later Enterprise release; response processing is off in the gateway configuration | [Signatures](signatures.md), [Editions](../editions.md) |
| **File contents** in multipart uploads | File names and part headers are inspected; the content of a file part is not scanned, and there is no malware scanning | [Pipeline](pipeline.md) |
| **Values of well-known third-party vendor cookies** (Akamai Bot Manager `_abck`, `ak_bmsc`, `bm_sz`, `bm_sv`, `bm_mi`; Mixpanel `mp_*_mixpanel`; IAB `usprivacy`; Xandr `anj`; Parse.ly `_parsely_*`) | Signatures skip these values by default: the cookies belong to a vendor's script or edge service, not to your application, and their encoded formats match CRS shell and SQL rules on ordinary browser traffic. Cookie names, rules that read the whole `Cookie` header, the OpenAPI model and virtual patches still see them. Set `signatures.inspectVendorCookies: true` to scan them, or declare the cookie in the operation's OpenAPI parameters | [Signatures](signatures.md#defaults-for-browser-traffic) |
| **Scores from `text/plain` request bodies** | A `text/plain` body (beacons, CORS-simple requests) is inspected and its findings are logged with `excludedBy: signatures.scoreTextPlainBodies`, but they do not add to the score unless an OpenAPI operation declares the body type or `signatures.scoreTextPlainBodies: true` is set | [Signatures](signatures.md#defaults-for-browser-traffic) |
| **Bodies above `maxBodyBytes`** | The `oversizeAction` applies: `block` (default) or `allowUninspected` | [Protocols](protocols.md#request-bodies) |
| **Layer 3 and 4 DDoS** | Volumetric, SYN and connection floods never reach FastWAF; use your cloud or network provider. Local rate limits count requests per data-plane pod after the gateway has accepted them; distributed limiting and adaptive layer-7 DDoS protection are later Enterprise releases | [Sizing](../operations/sizing.md) |
| **Bots and JavaScript challenges** | There is no bot scoring, CAPTCHA, JavaScript challenge or IP reputation. Static rules can match headers and source CIDRs | [FastWafPolicy](../reference/fastwafpolicy.md) |
| **TLS** | The gateway terminates TLS; FastWAF sees decrypted requests and does not inspect TLS parameters | [Architecture](architecture.md) |
| **Traffic that bypasses the gateway** | Only requests that pass through a Gateway with a `FastWafPolicy` are inspected; keep the data plane unreachable from workloads | [Security notes](../operations/security.md) |
| **Telemetry export over OTLP** | Traces and logs only, no OTLP metrics (use Prometheus). Head sampling only; `http/json` and compression are not supported. Spans hold no header values, cookies, query values or bodies | [Observability](../operations/observability.md#otlp-traces-and-logs) |

Anything that is not inspected is still subject to the gateway's own protections, such as its timeouts and
connection limits.
