# Gateway hardening against HTTP/2 floods

FastWAF inspects requests that the gateway has already accepted and decoded. Attacks on the HTTP/2 connection itself
never reach it: they are stopped, or not, by the gateway's HTTP stack. This page lists the gateway settings that
FastWAF requires or recommends, per gateway, and FastWAF's own limits on the connection from the gateway.

| Class | What it does | Where it is handled |
|---|---|---|
| Rapid Reset (CVE-2023-44487) | the client opens streams and resets them at once, so the server pays for the work but the concurrent-stream limit is never reached | the gateway's HTTP/2 implementation and its per-connection stream limit |
| CONTINUATION flood | an unbounded sequence of CONTINUATION frames keeps a header block open and grows memory | the gateway's header size and count limits and its HTTP/2 implementation |
| MadeYouReset (CVE-2025-8671) | the client makes the server send the resets, which defeats counters that count only client resets | the gateway's HTTP/2 implementation |
| Connection and slow-client floods | many connections, or connections that send nothing | connection limits, header and request timeouts, overload protection |

Three rules apply to every gateway:

1. **Run a gateway release that contains the vendor fixes.** The gateway versions that FastWAF is tested with are
   newer than the fixes for the three classes above. Read the vendor's security advisories when you choose a version
   and when you upgrade. FastWAF cannot see these attacks and cannot compensate for an old gateway.
2. **Set the limits below on the listener that carries FastWAF-protected routes.** They are cheap, and they bound the
   work a single client can create before FastWAF is called.
3. **Keep the data plane reachable only from the gateway** (network policy, mutual TLS; see
   [Gateway TLS](gateway-tls.md)). The data plane is not an internet-facing server.

Values in the examples are starting points. Size them from your own traffic.

## What FastWAF requires and recommends

| Setting | Why | Level |
|---|---|---|
| Per-connection buffer at least the largest `maxBodyBytes` plus 1 MiB | otherwise the gateway answers 413 before FastWAF sees the body | required; written for you unless you own the listener policy |
| Cap on concurrent HTTP/2 streams per connection (about 100) | bounds the work one connection can put in flight, and with it the FastWAF streams one client can hold | recommended |
| Cap on request header size and count | the gateway rejects oversize headers before the `limits.maxHeaderBytes` and `limits.maxHeaders` of the policy apply; keep it at or above them | recommended |
| Timeout for receiving the request headers and the whole request | slow requests hold a gateway stream and a FastWAF stream open | recommended |
| Idle timeouts for connections and streams | releases abandoned connections | recommended |
| Cap on downstream connections per proxy, or overload protection of the proxy | keeps the proxy alive under a connection flood | recommended |
| Memory limit on the gateway proxy pods | lets overload protection act before the pod is killed | recommended |

## Envoy Gateway

Tested with Envoy Gateway 1.10. A `ClientTrafficPolicy` targets the `Gateway`. FastWAF writes a `ClientTrafficPolicy`
named `fastwaf-<gateway>` only when the Gateway has none; if you write one, put the buffer limit and the request id
setting that [Envoy Gateway](../gateways/envoy-gateway.md) asks for into it, together with these fields:

```yaml
apiVersion: gateway.envoyproxy.io/v1alpha1
kind: ClientTrafficPolicy
metadata: {name: edge, namespace: infra}
spec:
  targetRefs:
    - {group: gateway.networking.k8s.io, kind: Gateway, name: edge}
  headers:
    requestID: Generate
  connection:
    bufferLimit: 5Mi
    connectionLimit:
      value: 10000
      closeDelay: 2s
  http2:
    maxConcurrentStreams: 100
    onInvalidMessage: TerminateConnection
  maxRequestHeaderLimit: 64Ki
  timeout:
    http:
      requestHeadersReceivedTimeout: 10s
      requestReceivedTimeout: 60s
      idleTimeout: 120s
      streamIdleTimeout: 120s
    tcp:
      tlsHandshakeTimeout: 10s
```

| Field | Default in Envoy Gateway 1.10 | Note |
|---|---|---|
| `http2.maxConcurrentStreams` | 100 | explicit value documents the choice |
| `http2.onInvalidMessage` | `TerminateConnection` | keep it; `TerminateStream` is meant for L2 proxies |
| `maxRequestHeaderLimit` | 60Ki | a request over it gets 431 |
| `connection.connectionLimit.value` | none | the counter is per proxy replica; for HTTP listeners all listeners of a Gateway share one counter, each HTTPS listener has its own |
| `connection.maxAcceptPerSocketEvent` | 1 | leave as is |
| `timeout.http.requestHeadersReceivedTimeout` | disabled | set it to bound slow headers |
| `timeout.http.idleTimeout` | 1 hour | |
| `timeout.http.streamIdleTimeout` | 5 minutes | |

**Overload manager.** Envoy Gateway writes the Envoy overload manager into the bootstrap of every managed proxy: a
limit of 50000 active downstream connections per proxy, and, when the Envoy container has a memory limit, heap
monitoring that releases memory at 76 % of the limit and answers every new request with 503 `envoy overloaded` at
78.4 %. There is no `EnvoyProxy` field for these values in 1.10, and a `Replace` or `JSONPatch` bootstrap can remove
them. What you control:

- set a memory limit on the Envoy container, otherwise the heap actions are not configured:

```yaml
apiVersion: gateway.envoyproxy.io/v1alpha1
kind: EnvoyProxy
metadata: {name: edge, namespace: infra}
spec:
  provider:
    type: Kubernetes
    kubernetes:
      envoyDeployment:
        container:
          resources:
            requests: {cpu: "1", memory: 1Gi}
            limits: {memory: 1Gi}
```

- reference it from the `GatewayClass` or `Gateway` (`parametersRef`);
- alert on `envoy_overload_envoy_overload_actions_stop_accepting_requests_active` and warn on
  `envoy_overload_envoy_resource_monitors_fixed_heap_pressure` above 90;
- scale the proxies on the memory of the `envoy` container (`ContainerResource` metric) before the heap threshold is
  reached.

Do not replace the whole bootstrap just to change these values; use `spec.bootstrap.type: Merge` or `JSONPatch` and
check the result with `egctl x translate`.

## kgateway

Tested with kgateway 2.5. The fields are on the `ListenerPolicy`. FastWAF writes its own `ListenerPolicy` only when
you have none; if you write one, carry over the buffer limit and the request id settings from
[kgateway](../gateways/kgateway.md).

```yaml
apiVersion: gateway.kgateway.dev/v1alpha1
kind: ListenerPolicy
metadata: {name: edge, namespace: infra}
spec:
  targetRefs:
    - {group: gateway.networking.k8s.io, kind: Gateway, name: edge}
  default:
    perConnectionBufferLimitBytes: 5242880
    transportSocketConnectTimeout: 10s
    httpSettings:
      http2ProtocolOptions:
        maxConcurrentStreams: 100
      maxHeadersCount: 100
      maxRequestHeadersKb: 64
      streamIdleTimeout: 120s
      idleTimeout: 120s
      maxConnectionDuration: 1h
      maxRequestsPerConnection: 10000
```

| Field | Note |
|---|---|
| `http2ProtocolOptions.maxConcurrentStreams` | Envoy's default is 1024; lower it |
| `maxHeadersCount` | HTTP/1 requests over it get 431, HTTP/2 streams are reset; Envoy's default is 100 |
| `maxRequestHeadersKb` | request header size limit |
| `transportSocketConnectTimeout` | closes connections that never finish the TLS handshake |
| `maxConnectionDuration`, `maxRequestsPerConnection` | force clients to reconnect, which also rebalances long-lived HTTP/2 connections across gateway pods |

kgateway 2.5 has no field for the Envoy overload manager or for a cap on downstream connections. Protect the proxy pods
with a memory limit and a horizontal autoscaler, and use the network provider's connection protection in front of the
gateway.

## Istio

Tested with Istio 1.32. Istio does not expose HTTP/2 stream limits in `AuthorizationPolicy`, `Telemetry` or
`ProxyConfig`. They are set with an `EnvoyFilter` on the gateway pods, the same API that FastWAF uses for its own
filter. Keep it separate from the controller-owned `fastwaf-<gateway>` filter and give it a different name.

```yaml
apiVersion: networking.istio.io/v1alpha3
kind: EnvoyFilter
metadata: {name: edge-http2-limits, namespace: infra}
spec:
  workloadSelector:
    labels:
      gateway.networking.k8s.io/gateway-name: edge
  configPatches:
    - applyTo: NETWORK_FILTER
      match:
        context: GATEWAY
        listener:
          filterChain:
            filter:
              name: envoy.filters.network.http_connection_manager
      patch:
        operation: MERGE
        value:
          typed_config:
            "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
            http2_protocol_options:
              max_concurrent_streams: 100
            max_request_headers_kb: 64
            common_http_protocol_options:
              max_headers_count: 100
              idle_timeout: 120s
            stream_idle_timeout: 120s
            request_headers_timeout: 10s
```

The field names are those of Envoy's `HttpConnectionManager`. Check the result on the pod with
`istioctl proxy-config listener <pod> -o json`, and retest the filter on every Istio upgrade, because `EnvoyFilter`
has weaker compatibility guarantees than the other Istio APIs. For a cap on downstream connections and heap-based
overload protection, Envoy's overload manager has to be added to the bootstrap, which Istio supports with an
`EnvoyFilter` that has `applyTo: BOOTSTRAP`. FastWAF does not generate or test that configuration; compare it with the
overload manager that your Istio version already writes into the bootstrap before you merge into it. Set a memory
limit on the gateway pods in any case.

## Traefik

Tested with Traefik 3.7. These are static configuration options of the entry point that serves the routes, set in
the Traefik installation (file, command-line arguments or the chart's values), not in Kubernetes resources:

```yaml
entryPoints:
  websecure:
    address: ":8443"
    http:
      maxHeaderBytes: 65536
      maxHeaderValueCount: 100
    http2:
      maxConcurrentStreams: 100
    transport:
      respondingTimeouts:
        readTimeout: 60s
        idleTimeout: 120s
      keepAliveMaxTime: 1h
      keepAliveMaxRequests: 10000
```

| Option | Default in 3.7 | Note |
|---|---|---|
| `http2.maxConcurrentStreams` | 250 | lower it |
| `http.maxHeaderBytes` | 1048576 | lower it towards `limits.maxTotalHeaderBytes` of the policy |
| `transport.respondingTimeouts.readTimeout` | 60s | covers reading the whole request including the body |
| `transport.respondingTimeouts.idleTimeout` | 180s | |
| `transport.keepAliveMaxTime`, `keepAliveMaxRequests` | no limit | for HTTP/2 Traefik sends GOAWAY when the limit is reached |

Traefik is built on Go's HTTP/2 server, so the fixes for the three classes come with the Go version of the Traefik
build; the release notes of a Traefik version name the Go version. Traefik has no overload manager. Limit load with
the `inFlightReq` and `rateLimit` middlewares on the routes, and size the pods. The generated `ForwardAuth`
middleware already sets `maxBodySize` from the policy.

## FastWAF's own limits on the gateway connection

The gateway connects to the data plane over gRPC (`ext_proc` and `ext_authz`, port 9002) or HTTP (forward-auth, port
8081). The data plane limits that connection itself, independently of the gateway:

| Setting (`dataplane.config.grpc`) | Default | Effect |
|---|---|---|
| `maxConcurrentStreamsPerConnection` | 1024 | HTTP/2 maximum concurrent streams per connection, and a concurrency limit per connection; a gateway proxy opens several connections |
| `maxStreams` | 10000 | concurrent streams per pod, across all connections; a stream over the limit is refused with gRPC `RESOURCE_EXHAUSTED` |
| `maxMessageBytes` | 17825792 (17 MiB) | largest gRPC message, which must exceed the 16 MiB body maximum; bigger messages are rejected |
| `keepaliveSeconds` | 30 | HTTP/2 PING interval that detects dead gateway connections |

The forward-auth listener has its own limits (`http.maxBodyBytes` 16 MiB, `http.maxHeaderBytes` 64 KiB,
`http.requestTimeoutSeconds` 10). The numbers are in the [CLI reference](../reference/cli.md).

### Load shedding and the failure mode

When the data plane cannot take a request, the gateway's configured failure mode decides what the client sees:

| Situation | What the data plane does | What the client sees |
|---|---|---|
| Stream limit reached | refuses the stream with `RESOURCE_EXHAUSTED`; counted in `fastwaf_shed_total` | the gateway applies its own fail mode: a closed route answers 5xx, an open route lets the request through |
| No evaluation slot in time (queue full or wait timeout), or the message deadline passed while the evaluation waited for CPU | decides `overloaded` under the policy's failure mode: `failClosed` gives 503, `failOpen` allows; counted in `fastwaf_shed_total`, `fastwaf_eval_rejected_total` and `fastwaf_failure_mode_applied_total` | 503 or the request passes |
| No snapshot yet | follows `noSnapshotAction` (default: the call fails and the gateway's fail mode applies) | see [Failure modes](../concepts/failure-modes.md) |

Alerts to set: a rising `fastwaf_shed_total`, any `fastwaf_eval_rejected_total`, a high `fastwaf_streams_active`
against `maxStreams`, and `fastwaf_admission_delay_seconds`. They mean that the data plane needs more CPU or replicas;
see [Sizing and limits](sizing.md#autoscaling). A flood that the gateway has already limited reaches FastWAF at the
reduced rate, so the gateway settings above also protect the data plane.
