# Conditions and reasons

The gateway controller writes the standard Gateway API conditions on GatewayClasses, Gateways, listeners and routes,
plus two FastWAF condition types, and an `Accepted` condition on each FastWAF gateway policy and override. Every
condition carries `observedGeneration`. Conditions of other types and route `status.parents[]` entries of other
controllers are kept.

## GatewayClass

| Type | Status | Reasons |
|---|---|---|
| `Accepted` | True | `Accepted` |
| `Accepted` | False | `InvalidParameters` (`parametersRef` is set), `UnsupportedVersion` (Gateway API bundle older than v1.6.0) |
| `SupportedVersion` | True / False | `SupportedVersion`, `UnsupportedVersion` |

`status.supportedFeatures`: `Gateway`, `ReferenceGrant`, `TCPRoute`, `TLSRoute`, `TLSRouteModeMixed`,
`TLSRouteModeTerminate`, `UDPRoute`.

## Gateway

| Type | Status | Reasons |
|---|---|---|
| `Accepted` | True | `Accepted`, `ListenersNotValid` (some listeners are not valid) |
| `Accepted` | False | `ListenersNotValid` (none is), `UnsupportedAddress` (`spec.addresses` is set), `Pending` (the class is not accepted) |
| `Programmed` | True | `Programmed`: the Service has an address and a Ready proxy pod has applied the current snapshot |
| `Programmed` | False | `AddressNotAssigned` (no address yet), `Pending` (waiting for a Ready pod to apply the snapshot; the message counts the pods), `Invalid` |

## Listener

| Type | Status | Reasons |
|---|---|---|
| `Accepted` | False | `UnsupportedProtocol` (not `TCP`, `TLS` or `UDP`), `PortUnavailable` (9090 and 9444 are the proxy's own ports), `UnsupportedValue` (unknown TLS mode) |
| `ResolvedRefs` | False | `InvalidCertificateRef` (missing Secret, bad PEM, key does not match, larger than 64 KiB, or the namespace is not in `gateway.namespaces`), `RefNotPermitted` (a certificate in another namespace), `InvalidRouteKinds` |
| `Conflicted` | True | `ProtocolConflict` (TCP and TLS on one port), `HostnameConflict` (same port, protocol and hostname) |
| `Programmed` | False | `Invalid` (the listener is not valid, or a proxy pod cannot bind its port; the message has the pod's error), `Pending` (a second TCP or UDP listener on a port: only TLS listeners can share a port) |
| `fastwaf.franshub.io/Override` | True | `OverrideActive`: a [`FastWafListenerOverride`](listeneroverride.md) is in force. Absent otherwise |

`attachedRoutes` counts every accepted route, also routes that lose a TCP or UDP listener to an older route.

## Route (`status.parents[]` entry for a FastWAF Gateway)

| Type | Status | Reasons |
|---|---|---|
| `Accepted` | False | `NoMatchingParent` (no listener matches `sectionName` and `port`, or the Gateway is not accepted), `NotAllowedByListeners` (kind or namespace), `NoMatchingListenerHostname` (TLSRoute) |
| `ResolvedRefs` | False | `BackendNotFound`, `RefNotPermitted` (cross-namespace backend without a `ReferenceGrant`), `InvalidKind`, `UnsupportedValue` (headless Service) |
| `fastwaf.franshub.io/PolicyAttached` | True | `Attached`: a [`FastWafBrokerPolicy`](brokerpolicy.md) inspects the route's MQTT traffic |
| `fastwaf.franshub.io/PolicyAttached` | False | `AppProtocol`: parsed only because a backend port has `appProtocol: mqtt`, every operation allowed. `Invalid`: the policy does not compile, every topic operation is denied |

`PolicyAttached` is absent on routes without MQTT inspection.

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
| Gateway | Warning | `ListenerOverride` | a listener override is in force |
| Gateway | Warning | `SnapshotInvalid` | the Gateway's snapshot cannot be built |
| FastWafBrokerPolicy | Warning | `Invalid` | the policy does not compile |
| FastWafListenerOverride | Warning | `OverrideExpired` | the override has expired |
