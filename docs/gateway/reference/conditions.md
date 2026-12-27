# Conditions and reasons

The gateway controller writes the standard Gateway API conditions on GatewayClasses, Gateways, listeners and routes,
plus two FastWAF condition types, and an `Accepted` condition on each FastWAF gateway policy and override. Every
condition carries `observedGeneration`. Conditions of other types and route `status.parents[]` entries of other
controllers are kept.

## GatewayClass

| Type | Status | Reasons |
|---|---|---|
| `Accepted` | True | `Accepted` |
| `Accepted` | False | `InvalidParameters` (`parametersRef` does not lead to a valid [`FastWafProxyConfig`](proxyconfig.md)), `UnsupportedVersion` (Gateway API bundle older than v1.6.0) |
| `SupportedVersion` | True / False | `SupportedVersion`, `UnsupportedVersion` |

`status.supportedFeatures` lists the Gateway API features served, see [Conformance](../conformance.md#supported-features).

## Gateway

| Type | Status | Reasons |
|---|---|---|
| `Accepted` | True | `Accepted`, `ListenersNotValid` (some listeners are not valid) |
| `Accepted` | False | `ListenersNotValid` (none is), `UnsupportedAddress` (`spec.addresses` is set), `Pending` (the class is not accepted), `InvalidParameters` (`infrastructure.parametersRef` does not lead to a valid [`FastWafProxyConfig`](proxyconfig.md); running proxies stay as they are), `NamespaceNotAllowed` (the namespace is not admitted for the class, see [Security model](../security-model.md)), `LimitExceeded` (the namespace already has `gateway.tenancy.maxGatewaysPerNamespace` older Gateways of FastWAF classes) |
| `Programmed` | True | `Programmed`: the Service has an address and a Ready proxy pod has applied the current snapshot |
| `Programmed` | False | `AddressNotAssigned` (no address yet), `Pending` (waiting for a Ready pod to apply the snapshot, for the proxies' certificate, or for a certificate, client CA or proxy object that the controller cannot read, or for the [WAF policies of its HTTP routes](../http.md#every-route-has-a-waf-policy); the message says which), `NameInUse` (a proxy object with the Gateway's name belongs to another Gateway and is left alone), `Invalid` (the Gateway is not accepted, no listener can be programmed, or the snapshot cannot be built) |

## Listener

| Type | Status | Reasons |
|---|---|---|
| `Accepted` | False | `UnsupportedProtocol` (not `HTTP`, `HTTPS`, `TLS`, `TCP` or `UDP`), `PortUnavailable` (9090, 9091 and 9444 are the proxy's own ports), `UnsupportedValue` (unknown TLS mode, `Passthrough` on an `HTTPS` listener, or client certificate validation mode `AllowInsecureFallback`), `NoValidCACertificate` (no client CA reference is usable) |
| `ResolvedRefs` | False | `InvalidCertificateRef` (missing Secret, bad PEM, key does not match, larger than 64 KiB, over the namespace's [budget](../operations/certificates.md#listener-certificates) or the 128 references of a Gateway, or the namespace is not in `gateway.namespaces`), `InvalidCACertificateRef` (client CA ConfigMap missing, without a usable `ca.crt`, larger than 64 KiB, over the budget, or the namespace is not in `gateway.namespaces`), `InvalidCACertificateKind` (a client CA that is not a ConfigMap), `RefNotPermitted` (a certificate or client CA in another namespace), `Pending` (a certificate or client CA was not read: the Gateway is not accepted, or the message has the error of the read), `InvalidRouteKinds` |
| `Conflicted` | True | `ProtocolConflict` (for example TCP and TLS on one port; HTTPS and TLS may share one), `HostnameConflict` (same port and hostname) |
| `Programmed` | False | `Invalid` (the listener is not valid, or a proxy pod cannot bind its port; the message has the pod's error), `Pending` (a second TCP or UDP listener on a port: only HTTP, HTTPS and TLS listeners can share a port; or a reference that was not read yet) |
| `fastwaf.franshub.io/Override` | True | `OverrideActive`: a [`FastWafListenerOverride`](listeneroverride.md) is in force. Absent otherwise |

`attachedRoutes` counts every accepted route, also routes that lose a TCP or UDP listener to an older route.

## Route (`status.parents[]` entry for a FastWAF Gateway)

| Type | Status | Reasons |
|---|---|---|
| `Accepted` | False | `NoMatchingParent` (no listener matches `sectionName` and `port`, or the Gateway is not accepted), `NotAllowedByListeners` (kind or namespace), `NoMatchingListenerHostname` (HTTPRoute, GRPCRoute, TLSRoute), `Conflicted` (an older route of the other HTTP kind has the hostname), `UnsupportedValue` or `IncompatibleFilters` (no rule of an HTTP route can be [served](../http.md#what-is-not-served)), `LimitExceeded` (over a per-Gateway budget: routes per namespace, backendRefs per route or snapshot objects; older routes keep their place) |
| `ResolvedRefs` | False | `BackendNotFound`, `RefNotPermitted` (cross-namespace backend without a `ReferenceGrant`), `InvalidKind`, `UnsupportedValue` (a Service of type `ExternalName`, a Service without a selector, or a Service whose endpoints are [not the pods it selects](../security-model.md#backends-are-the-pods-a-service-selects)), `UnsupportedProtocol` (`appProtocol` of a backend port), `InvalidCACertificateRef` or another reason of the `BackendTLSPolicy` of a backend |
| `PartiallyInvalid` | True | `UnsupportedValue`, `IncompatibleFilters`: the rules named in the message answer 500, the others are served |
| `fastwaf.franshub.io/PolicyAttached` | True | `Attached`: a [`FastWafBrokerPolicy`](brokerpolicy.md) inspects the route's MQTT traffic |
| `fastwaf.franshub.io/PolicyAttached` | False | `AppProtocol`: parsed only because a backend port has `appProtocol: mqtt`, every operation allowed. `Invalid`: the policy does not compile, every topic operation is denied |

On an `HTTPRoute` or `GRPCRoute` the condition tells about a [`FastWafRoutePolicy`](routepolicy.md): `Attached`, or `Invalid`
when rules answer 500 because of it. `PolicyAttached` is absent on routes without a policy or MQTT inspection, and on a `parentRef` that reaches only TLS `Passthrough`
listeners.

## BackendTLSPolicy (`status.ancestors[]` entry for a FastWAF Gateway)

| Type | Status | Reasons |
|---|---|---|
| `Accepted` | False | `Conflicted` (an older policy has the same target), `NoValidCACertificate`, `Invalid` (for example `wellKnownCACertificates`) |
| `ResolvedRefs` | False | `InvalidCACertificateRef`, `InvalidKind`, `Pending` (a CA ConfigMap was not read) |

## FastWafRoutePolicy (`status.ancestors[]` entry for a FastWAF Gateway)

| Type | Status | Reasons |
|---|---|---|
| `Accepted` | False | `Invalid`, `Conflicted` (an older policy has the same target), `TargetNotFound` (the route has no rule of that name), `InvalidSecretRef`, `Pending` (the Secret was not read), `LimitExceeded` |
| `ResolvedRefs` | False | `InvalidSecretRef`, `Pending` |

## FastWAF gateway policies and overrides

`FastWafBrokerPolicy`, `FastWafListenerPolicy` and `FastWafListenerOverride` report one condition in
`status.conditions`:

| Type | Status | Reasons |
|---|---|---|
| `Accepted` | True | `Accepted` |
| `Accepted` | False | `Invalid`, `Expired` (overrides), `NotInspectable` (broker policies), `Conflicted`, `TargetNotFound` |

The message of `Accepted=True` lists what the object applies to and, after `not applied:`, the targets it does not
apply to and why. Reasons per kind are in each reference page.

```sh
kubectl get fastwafbrokerpolicies,fastwaflistenerpolicies,fastwaflisteneroverrides -A
kubectl -n iot get fastwaflistenerpolicy edge-mqtts -o jsonpath='{.status.conditions[?(@.type=="Accepted")].message}'
```

## Events

| Object | Type | Reason | When |
|---|---|---|---|
| Gateway | Warning | `InvalidCertificateRef`, `RefNotPermitted` | a listener certificate cannot be used (the message never contains key material) |
| Gateway | Warning | `LimitExceeded` | a listener is over the number of objects a Gateway may reference |
| Gateway | Warning | `ReferenceOutdated` | a certificate or client CA in use may be older than its object: the new version cannot be read, or does not fit in the namespace's budget |
| Gateway | Warning | `ListenerOverride` | a listener override is in force |
| Gateway | Warning | `SnapshotInvalid` | the Gateway's snapshot cannot be built; the proxies keep the last one |
| Gateway | Warning | `NameInUse` | a proxy object with the Gateway's name belongs to another Gateway |
| FastWafBrokerPolicy | Warning | `Invalid` | the policy does not compile |
| FastWafListenerOverride | Warning | `OverrideExpired` | the override has expired |
