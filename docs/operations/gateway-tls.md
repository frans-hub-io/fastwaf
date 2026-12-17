# TLS between the gateway and the data plane

By default the gateway calls the data plane over plain gRPC and HTTP, and
[NetworkPolicy](security.md#keep-the-data-plane-unreachable-from-workloads) decides who may connect. With gateway TLS
the data plane also proves its identity to the gateway, and it accepts calls only from gateways that hold a client
certificate from your gateway CA. This is requirement FW-R93. NetworkPolicy stays on as the second control.

Gateway TLS is off by default. It is separate from the [internal TLS](security.md#internal-tls) between the controller
and the data plane.

## What is protected

| Port | Used by | Protected |
|---|---|---|
| 9002 | ext_proc (Envoy Gateway, kgateway, Istio) and ext_authz, gRPC | yes, with `listeners` containing `grpc` |
| 8081 | forward-auth (Traefik, `ExternalAuth`), HTTP | yes, with `listeners` containing `http` |
| 9444 | snapshot stream from the controller | always TLS, a separate setting |
| 9090 | metrics and health | no |

The gRPC listener offers ALPN `h2`; the HTTP listener offers `h2` and `http/1.1`. TLS 1.2 and 1.3 are accepted.

## Server certificate

The data plane serves one certificate. Its names (SANs) are the Service name, `<service>.<namespace>`,
`<service>.<namespace>.svc` and `<service>.<namespace>.svc.<clusterDomain>`. Gateways verify the server name
`<service>.<namespace>.svc` by default (`serverName` in the controller configuration).

## Client certificate verification

When a client CA is configured (`tls.gateway.clientCaFile`), the data plane asks the gateway for a certificate and
verifies it against that CA. `clientAuth` decides what a missing certificate means:

| `clientAuth` | Behaviour |
|---|---|
| `required` (default) | a connection without a valid client certificate is refused in the handshake |
| `optional` | a connection without a certificate is accepted (server-authenticated TLS only); a certificate that is presented is still verified, and a bad one is refused |
| `none` | no client CA, no client certificate is requested; the server certificate only |

`clientSans` lists exact DNS SANs that client certificates must carry; empty means any certificate issued by the CA.
When the chart issues the certificates (`helm` and `certManager` modes) it sets `clientSans` to the client
certificate's name, `fastwaf-gateway-client`, so a certificate that the same issuer signed for another workload is
refused (`san_mismatch`). Set `tls.gateway.clientSans` to replace that list, for example when a gateway presents a
certificate you issued yourself; with `existingSecret` the chart sets none, so set it to the DNS SAN of your client
certificates. Keep the gateway CA private to this use all the same.

## Install

The chart creates the CA, the server certificate and the client certificate Secret, either with cert-manager or with
Helm. See [Helm values](../reference/helm-values.md) for `tls.gateway.*`.

```yaml
tls:
  gateway:
    enabled: true
    clientAuth: required
    clientSecretNamespaces: [istio-ingress]
networkPolicy:
  gatewaySelectors:
    - namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: envoy-gateway-system}}
      podSelector: {matchLabels: {app.kubernetes.io/managed-by: envoy-gateway}}
```

`clientSecretNamespaces` lists the namespaces, besides the release namespace, that get a copy of the client Secret.
Istio gateway pods and Traefik routes need it (see the table below). With cert-manager mode the namespaces need a
`ClusterIssuer` in `certManager.issuerRef`.

The Secret and CA names in the examples below are placeholders; the chart's names are in
[Helm values](../reference/helm-values.md). The controller then writes the gateway objects that use TLS. Where a gateway cannot be configured by the controller,
it adds a warning to the policy status and the controller log (`status.warnings`), and says what you must write
yourself.

## Rotation

- The certificate, key and CA files are polled every `reloadSeconds` (default 10). A changed file is loaded without a
  restart. New connections use the new certificates; connections that are open continue with the old ones until they
  close.
- cert-manager renewal therefore needs no restart of the data plane. The default certificate lifetime is 90 days,
  renewed 30 days before expiry (`certManager.duration`, `renewBefore`).
- In Helm mode, certificates are valid 730 days (`helm.certValidityDays`) and the chart renews them when they are
  within `helm.renewBeforeDays` (180) of expiry. Prefer cert-manager where you have it.
- The gateways read the client certificate Secrets, not FastWAF. Check how your gateway picks up a changed Secret
  before you rely on short lifetimes.
- A failed reload keeps the previous certificate; `fastwaf_gateway_tls_reloads_total{result="error"}` counts it.
  Alert on it and on `fastwaf_gateway_tls_cert_expiry_timestamp_seconds` minus `time()` falling below a week.

## Metrics

| Metric | Meaning |
|---|---|
| `fastwaf_gateway_tls_handshakes_total{listener, result}` | handshakes by listener (`grpc`, `http`) and result |
| `fastwaf_gateway_tls_reloads_total{result}` | certificate reloads, `ok` or `error` |
| `fastwaf_gateway_tls_cert_expiry_timestamp_seconds` | `notAfter` of the served certificate |

Handshake results:

| Result | Meaning |
|---|---|
| `ok` | handshake completed with a verified client certificate |
| `ok_no_client_cert` | `clientAuth: optional` and the peer presented no certificate. Should be zero once all gateways have one |
| `plaintext` | the first byte was not a TLS record: a gateway or a probe calls without TLS. Typical after enabling TLS before the gateway is configured |
| `no_client_cert` | `required` and the peer sent none |
| `unknown_ca` | the client certificate is not signed by the gateway CA |
| `expired` | the client certificate is expired (or not yet valid) |
| `bad_client_cert` | another certificate error |
| `san_mismatch` | the certificate does not carry one of `clientSans` |
| `peer_alert` | the gateway rejected the data-plane certificate (wrong CA or name on the gateway side) |
| `timeout` | no TLS record within 1 second of the connection, or no completed handshake within `handshakeTimeoutSeconds` |
| `limited` | refused at once: 1024 handshakes were in progress on the listener, or 128 from the same source address (IPv6: /64) |
| `evicted` | closed before sending anything, to make room for a new connection on a full listener |
| `protocol` | another TLS error |
| `io` | the connection broke during the handshake |

Alert on any result other than `ok` growing. `plaintext` and `no_client_cert` right after an install usually mean the
gateway still uses the old, plain configuration.

## NetworkPolicy as the second control

Keep `networkPolicy.enabled: true`. The data-plane ingress on 9002 and 8081 is allowed only from
`networkPolicy.gatewaySelectors`. TLS and NetworkPolicy fail in different ways: a stolen client certificate does not
help a workload that cannot reach the port, and a missing NetworkPolicy rule does not help a workload without a
certificate. Where a gateway cannot present a client certificate, NetworkPolicy is the only control left (see below).

## What each gateway covers

| Gateway | Server TLS | Client certificate | Who writes the gateway side | Limits |
|---|---|---|---|---|
| Envoy Gateway | yes | yes, with the Backend API and `envoyGateway.backend: true` | controller, through an Envoy Gateway `Backend` rendered by the chart | otherwise a `BackendTLSPolicy` and `EnvoyProxy` client certificate you write; see [Envoy Gateway](#envoy-gateway) |
| kgateway | yes | yes | controller, through `BackendConfigPolicy` | not yet verified on kind for the ext_proc cluster |
| Istio | yes | yes | controller (`mutual`) or the mesh (`istioMutual`) | Secret in every gateway namespace, or mesh membership |
| Traefik | yes | yes | controller, in the `Middleware` | Secrets in every route namespace |
| ExternalAuth | depends on the gateway | depends on the gateway | you | documented only |

Where a gateway falls back to server-authenticated TLS plus NetworkPolicy (no client certificate), the controller
reports that as a warning on the policy. Read the warning: it means any workload that can reach the port also passes
TLS.

### Envoy Gateway

Enable the `Backend` API in Envoy Gateway's own configuration first
(`config.envoyGateway.extensionApis.enableBackend: true` in its Helm values; it is off by default in Envoy Gateway
1.10), then set `tls.gateway.envoyGateway.backend: true`. The chart renders an Envoy Gateway `Backend` that points at
the data-plane Service and carries the TLS settings, and the controller references it from
`EnvoyExtensionPolicy.extProc[].backendRefs` and adds it to the `ReferenceGrant`:

```yaml
apiVersion: gateway.envoyproxy.io/v1alpha1
kind: Backend
metadata: {name: fastwaf-dataplane, namespace: fastwaf-system}
spec:
  type: KubernetesService
  kubernetesService: {name: fastwaf-dataplane, port: 9002}
  tls:
    caCertificateRefs: [{group: "", kind: Secret, name: fastwaf-dataplane-gateway-tls}]
    sni: fastwaf-dataplane.fastwaf-system.svc
    clientCertificateRef: {name: fastwaf-gateway-client}
    alpnProtocols: [h2]
```

Known limit: Envoy Gateway up to 1.10 does not deliver the client certificate Secret to `extProc` clusters
([envoyproxy/gateway#9726](https://github.com/envoyproxy/gateway/issues/9726)). Envoy keeps waiting for the Secret and
every request on the affected routes fails closed with 500. Until it is fixed in Envoy Gateway, use `clientAuth: none`
with Envoy Gateway (server-authenticated TLS, the chart then leaves `clientCertificateRef` out of the `Backend`) and
keep NetworkPolicy tight. The controller warns when the `Backend` carries a client certificate.

`caCertificateRefs` names the data-plane server Secret; Envoy Gateway reads only its `ca.crt`. The client Secret is in
the same namespace as the `Backend`, as Envoy Gateway requires.

Do not set `backend: true` (or `auto`) while the Backend API is disabled: the Backend CRD exists either way, but Envoy
Gateway does not program an `EnvoyExtensionPolicy` that references a disabled `Backend`. Check the policy's status in
Envoy Gateway after the switch.

With `backend: false` (the default) the controller references the Service and warns that the TLS settings are
yours:

- server TLS from a `BackendTLSPolicy` you write for the data-plane Service, and the client certificate from
  `EnvoyProxy.spec.backendTLS.clientCertificateRef` (a Secret in the `EnvoyProxy` namespace);
- without a client certificate, run the data plane with `clientAuth: optional` and rely on NetworkPolicy;
- without either, Envoy calls the TLS listener in plain text and every request on the affected routes fails closed
  (`plaintext` handshakes).

With TLS, the controller drops the active health check on the data-plane admin port: Envoy would run it over the
cluster's TLS transport socket, and the admin port is plain. Passive outlier detection stays. The controller warns
about this.

### kgateway

The controller adds a `tls` block to the installation-level `BackendConfigPolicy` on the data-plane Service:

```yaml
apiVersion: gateway.kgateway.dev/v1alpha1
kind: BackendConfigPolicy
metadata: {name: fastwaf-dataplane, namespace: fastwaf-system}
spec:
  targetRefs:
    - {group: "", kind: Service, name: fastwaf-dataplane}
  tls:
    secretRef: {name: fastwaf-gateway-client}
    sni: fastwaf-dataplane.fastwaf-system.svc
    verifySubjectAltNames: [fastwaf-dataplane.fastwaf-system.svc]
    alpnProtocols: [h2]
```

The Secret is in the data-plane namespace. Without a client certificate (`clientCertificate: false`) the policy uses
`simpleTLS: true`.

!!! warning "Not yet verified"
    That `BackendConfigPolicy` TLS applies to the cluster that a `GatewayExtension` `grpcService` uses for ext_proc has
    not been verified on kind yet. Check with the handshake metrics after you enable TLS: if
    `fastwaf_gateway_tls_handshakes_total{result="plaintext"}` keeps growing, kgateway still calls in plain text.

### Istio

Two modes, `tls.gateway.istio.mode` in the chart.

**`mutual` (default).** The installation-level `DestinationRule` for the data-plane host gets
`trafficPolicy.tls`:

```yaml
apiVersion: networking.istio.io/v1
kind: DestinationRule
metadata: {name: fastwaf-dataplane, namespace: fastwaf-system}
spec:
  host: fastwaf-dataplane.fastwaf-system.svc.cluster.local
  trafficPolicy:
    tls:
      mode: MUTUAL
      credentialName: fastwaf-gateway-client
      sni: fastwaf-dataplane.fastwaf-system.svc
      subjectAltNames: [fastwaf-dataplane.fastwaf-system.svc]
```

Istio resolves `credentialName` in the namespace of the gateway proxy, so the client Secret must exist in the
namespace of every Istio gateway pod. List those namespaces in `tls.gateway.clientSecretNamespaces`. Istio also
checks that the gateway pod's ServiceAccount may read the Secret, and answers "not authorized to read secrets" in the
istiod log otherwise (Envoy then reports `Secret is not supplied by SDS` and requests fail closed). List the
ServiceAccounts in `tls.gateway.istio.gatewayServiceAccounts` (`name` and `namespace`; the ServiceAccount of a Gateway
API `Gateway` named `edge` is `edge-istio`) and the chart writes a Role and RoleBinding in each namespace. Istio
asks whether the ServiceAccount may list Secrets in the namespace, so the Role covers `get`, `list` and `watch` on all
Secrets there: keep the gateway pods in a namespace of their own. Istio caches a refusal for one minute; restart the
gateway pods if they were started before the grant. Without a client certificate the mode is `SIMPLE`.

**`istioMutual`.** The data plane is a member of the mesh and Istio provides the mutual TLS with its own workload
certificates. The controller writes `mode: ISTIO_MUTUAL`. FastWAF's own TLS must be off on the gRPC port (set
`tls.gateway.listeners: [http]`, or leave gateway TLS off), because the data plane's sidecar terminates the mesh TLS
and passes plain gRPC to it. You write the mesh policy that makes it mean something:

```yaml
apiVersion: security.istio.io/v1
kind: PeerAuthentication
metadata: {name: fastwaf-dataplane, namespace: fastwaf-system}
spec:
  selector:
    matchLabels: {app.kubernetes.io/name: fastwaf, app.kubernetes.io/component: dataplane}
  mtls: {mode: STRICT}
---
apiVersion: security.istio.io/v1
kind: AuthorizationPolicy
metadata: {name: fastwaf-dataplane-gateways, namespace: fastwaf-system}
spec:
  selector:
    matchLabels: {app.kubernetes.io/name: fastwaf, app.kubernetes.io/component: dataplane}
  action: ALLOW
  rules:
    - from:
        - source:
            principals: ["cluster.local/ns/istio-ingress/sa/istio-ingressgateway"]
      to:
        - operation: {ports: ["9002"]}
```

Use the namespace and service accounts of your own gateway pods, and the pod labels of your install. Without the
`AuthorizationPolicy`, any workload in the mesh may call the data plane.

### Traefik

The generated `Middleware` uses an `https` address and a `forwardAuth.tls` block:

```yaml
spec:
  forwardAuth:
    address: https://fastwaf-dataplane.fastwaf-system.svc:8081/v1/check/shop/fastwaf-orders-api
    tls:
      caSecret: fastwaf-gateway-client
      certSecret: fastwaf-gateway-client
```

Traefik reads both Secrets from the Middleware's namespace, so the client Secret must exist in every namespace where
the controller writes a Middleware (the route namespaces). List them in `tls.gateway.clientSecretNamespaces`. Traefik
verifies the server name from the host of the address. Without a client certificate there is no `certSecret`.

### Gateway API ExternalAuth

You write the filter, so you decide. The `ExternalAuth` filter takes a `backendRef`, and how TLS to that backend is set
up depends on the gateway (for example a `BackendTLSPolicy` on the Service). Use the data-plane server name above, and
a client certificate if your gateway can present one. Where it cannot, set `clientAuth: optional` and keep
NetworkPolicy tight.

## Troubleshooting

| Symptom | Likely cause |
|---|---|
| all requests fail after enabling TLS | the gateway still calls in plain text (`plaintext` handshakes) or does not trust the CA (`peer_alert`) |
| `unknown_ca` | the client certificate comes from another CA than the one in `ca.crt` of the data-plane Secret |
| `no_client_cert` | the gateway has no client certificate: Envoy Gateway with `envoyGateway.backend: false` and no `EnvoyProxy` client certificate, Istio Secret missing in the gateway namespace, Traefik Secret missing in the route namespace |
| `expired` | the client certificate was not renewed or the gateway does not reload the Secret |
| `peer_alert` on Istio | `subjectAltNames` or `sni` does not match the server certificate names |
