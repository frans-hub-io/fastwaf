# Gateway controller kind run (fastwaf-gw-c)

Image: `fastwaf:gw-c`. Gateway API v1.7.1 standard CRDs. server v1.37.0.


| Check | Measured | Threshold | Result |
|---|---|---|---|
| controller rollout (2 replicas) | `ready` | `ready` | PASS |
| leader lease held | `yes` | `yes` | PASS |
| GatewayClass Accepted | `True` | `True` | PASS |
| GatewayClass SupportedVersion | `True` | `True` | PASS |
| GatewayClass supportedFeatures | `Gateway ReferenceGrant TCPRoute TLSRoute TLSRouteModeTerminate UDPRoute` | `Gateway ReferenceGrant TCPRoute TLSRoute TLSRouteModeTerminate UDPRoute` | PASS |
| smoke Gateway Accepted | `True` | `True` | PASS |
| smoke Gateway Accepted reason (HTTP listener present) | `ListenersNotValid` | `ListenersNotValid` | PASS |
| listener http Accepted reason | `UnsupportedProtocol` | `UnsupportedProtocol` | PASS |
| listener mqtt-tls ResolvedRefs | `True` | `True` | PASS |
| listener bad-cert ResolvedRefs reason | `InvalidCertificateRef` | `InvalidCertificateRef` | PASS |
| listener mqtt attachedRoutes | `2` | `2` | PASS |
| listener coap supportedKinds | `UDPRoute` | `UDPRoute` | PASS |
| TCPRoute mqtt Accepted | `True` | `True` | PASS |
| TCPRoute mqtt ResolvedRefs | `True` | `True` | PASS |
| TCPRoute missing-backend ResolvedRefs reason | `BackendNotFound` | `BackendNotFound` | PASS |
| TLSRoute mqtt-tls Accepted | `True` | `True` | PASS |
| TLSRoute wrong-host Accepted reason | `NoMatchingListenerHostname` | `NoMatchingListenerHostname` | PASS |
| UDPRoute coap Accepted | `True` | `True` | PASS |
| provisioned Deployment | `1` | `1` | PASS |
| provisioned service | `fwgw-f0393bc0de` | `fwgw-f0393bc0de` | PASS |
| provisioned networkpolicy | `fwgw-f0393bc0de` | `fwgw-f0393bc0de` | PASS |
| provisioned PDB (1 replica: none) | `0` | `0` | PASS |
| proxy pod token automount | `false` | `false` | PASS |
| proxy terminationGracePeriodSeconds | `50` | `50` | PASS |
| proxy readOnlyRootFilesystem | `true` | `true` | PASS |
| Service ports | `tcp-1883 udp-5683 tcp-8883 tcp-9443` | `tcp-1883 udp-5683 tcp-8883 tcp-9443` | PASS |
| NetworkPolicy egress namespaces | `fwgw-smoke fwgw-smoke` | `fwgw-smoke fwgw-smoke` | PASS |
| status.addresses (ClusterIP) | `IPAddress` | `IPAddress` | PASS |
| Gateway Programmed reason (status-only build: proxy not Ready) | `Pending` | `Pending` | PASS |
| observedGeneration current | `1` | `1` | PASS |
| controller logs without key material | `0` | `0` | PASS |
| objects of a deleted Gateway removed | `0` | `0` | PASS |
| route status of a deleted Gateway removed | `<empty>` | `<empty>` | PASS |
| run A (unmodified suite): stalls in Setup | `yes (exit 1)` | `yes (expected)` | PASS |
| run A base Gateway all-namespaces Accepted/Programmed | `False/ListenersNotValid False/Invalid` | `False/ListenersNotValid (HTTP and HTTPS only)` | INFO |
| run A base Gateway backend-namespaces Accepted/Programmed | `False/ListenersNotValid False/Invalid` | `False/ListenersNotValid (HTTP and HTTPS only)` | INFO |
| run A base Gateway same-namespace Accepted/Programmed | `False/ListenersNotValid False/Invalid` | `False/ListenersNotValid (HTTP and HTTPS only)` | INFO |
| run A base Gateway same-namespace-with-https-listener Accepted/Programmed | `False/ListenersNotValid False/Invalid` | `False/ListenersNotValid (HTTP and HTTPS only)` | INFO |
| run B dry (status-only build, modified base, skip list) | `exit 1` | `recorded, not gated before track B's proxy` | INFO |
| run B base Gateway all-namespaces Accepted/Programmed | `True/Accepted False/Pending` | `True, then Programmed once a proxy is Ready` | INFO |
| run B base Gateway backend-namespaces Accepted/Programmed | `True/Accepted False/Pending` | `True, then Programmed once a proxy is Ready` | INFO |
| run B base Gateway same-namespace Accepted/Programmed | `True/Accepted False/Pending` | `True, then Programmed once a proxy is Ready` | INFO |
| run B base Gateway same-namespace-with-https-listener Accepted/Programmed | `True/Accepted False/Pending` | `True, then Programmed once a proxy is Ready` | INFO |
