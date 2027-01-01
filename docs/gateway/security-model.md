# Security model

This page describes who can change what in FastWAF Gateway, where the boundaries between tenants are, and what the
platform team configures. For the HTTP WAF see [Gateway hardening](../operations/gateway-hardening.md).

## Roles

| Role | Typical rights | Controls |
|---|---|---|
| Platform team | installs the chart, owns the release namespace | the GatewayClass, `gateway.*` chart values, the gateway CA, who may hold the override role |
| Gateway owner | `Gateway` and `FastWafListenerPolicy` in an admitted namespace | listeners, certificates, `allowedRoutes`, limits and HTTP settings up to the platform maxima; with `FastWafProxyConfig`, replicas, resources and Service type of the proxies up to theirs |
| Route owner | routes, Services, `FastWafBrokerPolicy` and `FastWafRoutePolicy` in their namespace | backends of their routes, the MQTT rules for them, and the authentication, session affinity, caching and compression of their HTTP routes |
| Override holder | the unbound ClusterRole `fastwaf-gateway-override-editor`, bound by the platform team | temporary `Observe` or `Passthrough` modes, at most 7 days |

## A Gateway is the trust boundary

Each Gateway gets its own proxy Deployment, Service, NetworkPolicy and address, its own snapshot, and its own proxy
certificate. Its listener keys go only to its own proxy pods. A change, an overload or a parser problem on one Gateway
does not reach the proxies of another.

Everything attached to one Gateway shares that Gateway's proxy pods: their memory budget, their listener limits and
their egress. The NetworkPolicy of a Gateway allows its proxies to reach the pods behind every backend Service of the
Gateway, and MQTT inspection is decided per route. Attach routes of several teams to one Gateway only when those teams
trust each other as one zone. Give a team that needs its own boundary its own Gateway.

To keep a Gateway for one team, leave `allowedRoutes.namespaces.from` at `Same` (the default), or use `Selector`
with a label that only that team's namespaces carry.

## Which namespaces may own Gateways

Gateways of a FastWAF class are accepted only in admitted namespaces. By default a namespace is admitted when it
carries the label `fastwaf.franshub.io/gateway-class` with the class name as value:

```sh
kubectl label namespace iot fastwaf.franshub.io/gateway-class=fastwaf
```

| Value | Default | Effect |
|---|---|---|
| `gateway.tenancy.namespaceSelector` | empty | A label selector that replaces the class label. |
| `gateway.tenancy.namespaces` | `[]` | Namespaces admitted in addition to the selector. |
| `gateway.tenancy.allNamespaces` | `false` | Admit every namespace. |
| `gateway.tenancy.maxGatewaysPerNamespace` | `8` | Accepted Gateways of FastWAF classes per namespace; the oldest win. |

A Gateway outside gets `Accepted=False` with reason `NamespaceNotAllowed`; one above the cap gets `LimitExceeded`.
Neither is provisioned. Restrict who may label namespaces in the same way as who may create them.

Each accepted Gateway runs `gateway.proxy.replicas` proxy pods and, with the default Service type, one LoadBalancer
Service, in the release namespace. A `ResourceQuota` on the release namespace bounds what all Gateways together may
use there.

## Budgets of one Gateway

Routes are admitted to a Gateway oldest first, and a new route that does not fit never displaces an older one:

| Value | Default | Effect |
|---|---|---|
| `gateway.tenancy.maxRoutesPerNamespace` | `64` | Routes from one namespace attached to one Gateway. |
| `gateway.tenancy.maxBackendRefsPerRoute` | `16` | backendRefs of one route; for HTTP and gRPC routes, different Service ports. |
| `gateway.tenancy.maxSnapshotObjects` | `4096` | Objects of one Gateway's snapshot (endpoints, policies, certificates). |
| (fixed) | 12 MiB, 48 MiB | Rules of the HTTP and gRPC routes of one namespace, and of all routes of one Gateway. |
| (fixed) | 4 MiB, 8 MiB | Settings from `FastWafRoutePolicy` for the routes of one namespace, and of one Gateway. |

A route over a budget gets `Accepted=False` with reason `LimitExceeded` on that Gateway, and the rest of the Gateway's
snapshot is built and pushed as usual.

## Backends are the pods a Service selects

The controller uses a backend Service only when:

- it has a selector;
- every EndpointSlice of it is managed by the Kubernetes EndpointSlice controller (label
  `endpointslice.kubernetes.io/managed-by: endpointslice-controller.k8s.io`);
- every endpoint is a pod of the Service's own namespace.

Otherwise the route gets `ResolvedRefs=False` with reason `UnsupportedValue`, its connections are drained, and its
share of new connections is refused. A Service refused for its own EndpointSlices is accepted again five minutes after
the last such slice is gone. The controller decides this from the Service's own EndpointSlices only: it does not read
tenants' pods, and objects in one namespace have no effect on the Services of another. Set
`gateway.tenancy.allowUnmanagedEndpoints: true` only when every route owner on the platform may choose the addresses
behind their Services, for example to reach a broker outside the cluster.

A headless Service has no address of its own: the proxies connect to its ready endpoints, at most 1000 for each port.

### Operating requirement: tenants do not write EndpointSlices or Endpoints

The controller relies on EndpointSlices being written by Kubernetes. Tenants must not have write access to
EndpointSlices or Endpoints. The default `edit` and `admin` roles of clusters created with Kubernetes 1.22 or later do
not grant it; a cluster created earlier keeps its roles when it is upgraded, and custom roles may grant it. Check every
tenant's users, groups and service accounts; each answer must be `no`:

```sh
for verb in create update patch; do
  kubectl auth can-i "$verb" endpointslices.discovery.k8s.io --as jane@example.com -n team-a
  kubectl auth can-i "$verb" endpoints --as jane@example.com -n team-a
done
```

For a group add `--as-group`; a service account is `--as system:serviceaccount:<namespace>:<name>`.

## Limits tenants may set

Gateway owners set limits and HTTP settings with a [`FastWafListenerPolicy`](reference/listenerpolicy.md) up to the maxima in
`gateway.proxy.limitMaxima`. The UDP reply ratio and allowance are capped at the built-in values by default; raise
those maxima only for listeners whose clients are known.

A [`FastWafProxyConfig`](reference/proxyconfig.md) sets the replicas, resources and Service type of a Gateway's proxies
up to `gateway.tenancy.proxyMaxima`. By default it cannot ask for a Service type the platform did not choose, other than
`ClusterIP`.

## NetworkPolicy

The NetworkPolicy of a Gateway works only when the CNI of the cluster enforces it. Confirm with a test pod that cannot
reach port 9090 of a proxy pod.

## Request headers a backend may trust

The proxy writes `X-Forwarded-For`, `X-Forwarded-Proto` and `X-Forwarded-Host`, and gives each request an `X-Request-Id`.
From a client it removes `Forwarded`, `X-Real-IP`, every other `X-Forwarded-*` and `X-Fastwaf-*`, and the headers with which
a proxy tells the original request or the path prefix it removed: `X-Original-URL`, `X-Original-URI`,
`X-Original-Method`, `X-Original-Host`, `X-Rewrite-URL`, `X-HTTP-Host-Override`, `X-Host`, `X-Script-Name`, `Script-Name`
and `Path-Info`. It treats a name with `_` for `-` as the same header. Those of a peer in
`http.clientAddress.trustedProxies` stay, if they are written with `-`. A request trailer with one of these names gets 400.
To give a backend such a header yourself, set it with a `RequestHeaderModifier` filter.

All other headers pass as the client sent them. A backend must not take the address, the certificate or the user of a
client from headers such as `True-Client-IP`, `X-Client-IP`, `X-Client-Cert` or `X-Remote-User`, unless a
`RequestHeaderModifier` filter or an authentication policy sets them. If your frameworks accept `X-HTTP-Method-Override`
and you do not need it, remove it with the same filter.

## Identity providers

A [`FastWafRoutePolicy`](reference/routepolicy.md) can make the proxies of a Gateway ask servers for signing keys and
tokens. They reach only public addresses and the ranges in `gateway.tenancy.identityProviderCIDRs`, over TLS with a
verified certificate, and follow no redirects. The Gateway's NetworkPolicy opens the ports those servers use, and DNS,
only while a route needs them. The DNS peer is `networkPolicy.dnsSelector`.

## Certificates and Secrets

- The controller reads a listener certificate Secret by name when a Gateway references it, in the Gateway's namespace
  and only in `gateway.namespaces`. It reads the ConfigMaps that `spec.tls.frontend` names as client CAs the same way.
  It has `get` on Secrets and ConfigMaps there, not `list` or `watch`, and reads a referenced object again every 30
  seconds.
- It reads the Secret of a login or of basic authentication the same way, in the namespace of the `FastWafRoutePolicy`, which must be in
  `gateway.namespaces`, and uses it only when its type is `fastwaf.franshub.io/oidc` or
  `fastwaf.franshub.io/basic-auth`.
- References are read only for Gateways that are accepted, at most 128 distinct objects per Gateway, and in turn from
  every namespace that has reads due.
- A Secret larger than 64 KiB is refused. Each namespace has its own budget for the certificate data the controller
  keeps, see [Certificates](operations/certificates.md#listener-certificates).
- A listener whose Gateway asks for client certificates is programmed only when every client CA reference is usable; it
  never runs without the check. See [Client certificates](operations/certificates.md#client-certificates).
- Keys stay in memory, in the controller and in the proxies. Both overwrite the copies they hold with zeros when they
  drop them, as far as the libraries in between allow.

## Controller and proxy identity

The controller pushes snapshots to the proxies over mutual TLS:

- The chart generates a CA (`fastwaf-gateway-mtls-ca`) and the controller's client certificate, or takes both from
  `gateway.tls.existingSecrets.ca` and `gateway.tls.existingSecrets.controller`.
- The controller issues each Gateway's proxies their own server certificate with the name
  `<gateway uid>.gateway.fastwaf-gateway-proxy.<release namespace>.svc`, stores it in the Secret `fwgw-<hash>-tls`
  next to the Deployment, and renews it `gateway.tls.proxyCertificates.renewBeforeDays` before it expires.
- The controller sends a Gateway's snapshot only to a proxy that presents that Gateway's certificate.
- Each snapshot names its Gateway (namespace, name, uid, generation). A proxy is started with its Gateway's identity
  and applies only snapshots of that Gateway, never an older generation than the one in force.
- The controller never takes over a proxy object that names another Gateway; the Gateway reports `NameInUse` instead.

With `existingSecrets`, use a CA dedicated to the gateway: the proxies accept snapshots from any certificate it signs
for the controller name.

## MQTT client identity

Topic rules with `%c` and `%u`, and client id lists, use what the client sends in CONNECT. How to tie them to the
client's certificate is described in the [`spec.mqtt.identity`](reference/brokerpolicy.md#specmqttidentity) section of
the `FastWafBrokerPolicy` reference.

## Checklist for the platform team

1. Decide which namespaces may own Gateways, and label them or set `gateway.tenancy`.
2. Set `gateway.tenancy.maxGatewaysPerNamespace` and a ResourceQuota on the release namespace.
3. Keep `gateway.tenancy.allowUnmanagedEndpoints` off unless backends outside the cluster are needed.
4. Review `gateway.proxy.limitMaxima`, in particular the UDP reply maxima, and `gateway.tenancy.proxyMaxima`.
5. List in `gateway.namespaces` only the namespaces whose Gateways terminate TLS.
6. Bind `fastwaf-gateway-override-editor` only for the people who may bypass inspection.
7. Give each team that needs its own boundary its own Gateway.
