# Architecture

| | Gateway controller | Proxy |
|---|---|---|
| Command | `fastwaf gateway controller` | `fastwaf gateway proxy` |
| Deployment | `fastwaf-controller`, created by the chart | `fwgw-<hash>`, one per Gateway, created by the controller |
| Replicas | 2 by default, one leader (Lease `fastwaf-controller`) | `gateway.proxy.replicas` (2 by default), all serve |
| Kubernetes API | yes (ServiceAccount `fastwaf-controller`) | no: no service account token, no RBAC |
| Identity | client certificate `fastwaf-gateway-controller.<namespace>.svc` | one server certificate per Gateway, issued by the controller, naming the Gateway's uid |
| Egress | API server, proxies on 9444 | only the pods behind each backend Service, on their target ports |
| Job | watches Gateway API objects and the FastWAF gateway kinds, writes status and events, provisions the proxies, pushes snapshots | accepts connections, applies limits and policy, forwards to backends, serves metrics |

Both run from the `fastwaf` image.

## One controller

The controller Deployment runs one process with two parts. The WAF controller compiles the `FastWafPolicy` objects and
writes their status. The gateway controller provisions the proxies and pushes their snapshots. The gateway controller
follows the leader election of the WAF controller, so the leader compiles the policies and publishes the Gateways.

The WAF controller also serves other gateways through the shared data plane, a separate Deployment. An installation
that only serves FastWAF's own Gateways leaves it out with `dataplane.enabled: false`.

The process has two admin ports: 9090 for the WAF controller and 9091 for the gateway controller.

## One proxy Deployment per Gateway

For each accepted Gateway of its class, the controller creates in the release namespace:

- a Deployment and a Service named `fwgw-<hash>` (the first 58 hex digits of the SHA-256 of the Gateway's namespace
  and name, so the name is 63 characters), with one Service port per listener port;
- a Secret `fwgw-<hash>-tls` with the proxies' snapshot server certificate, owned by the Deployment;
- a NetworkPolicy: ingress on the listener ports, on 9444 from the controller pods and on 9090 from
  `gateway.networkPolicy.monitoringSelectors`; egress only to the pods each backend Service selects, on their target
  ports;
- a PodDisruptionBudget with `minAvailable: 1` when the Gateway has two or more replicas.

Each Gateway gets its own address, may reuse ports another Gateway uses, and receives only its own certificates. A
parser problem or an overload on one Gateway does not reach another. When a Gateway is deleted, moves to
another class or is refused, its objects are deleted by label; the controller sets no finalizers on your objects. They
stay while the Gateway is accepted, also when none of its listeners can be programmed: the proxies then get a snapshot
without listeners and bind no port.

Every object carries the annotations `fastwaf.franshub.io/gateway` (`namespace/name`) and
`fastwaf.franshub.io/gateway-uid`. The controller never takes over an object whose annotation names another Gateway:
the Gateway then gets `Programmed=False` with reason `NameInUse`. When it cannot read who owns an object, it leaves
the object alone, reports `Programmed=False` with reason `Pending`, and tries again. The proxy pods also carry the Gateway's uid as a
label and in their environment, and the controller pushes to a pod only when both match the Gateway.

The Gateway's `status.addresses` come from the Service: the `LoadBalancer` ingress, or the ClusterIP with
`gateway.proxy.serviceType: ClusterIP`.

## Snapshots

The controller compiles everything one Gateway needs into a snapshot: settings (budgets, drain, TLS and UDP
defaults), the topology (listeners with their mode, limits and HTTP settings, routes), one endpoints object per backend Service
(its ClusterIP and port), the MQTT policies, the listener certificates and, with HTTP listeners, the WAF settings, bindings
and policies of the routes. Snapshots are content-addressed and pushed
over mutual TLS on port 9444, the same delivery the HTTP WAF uses, with a separate manifest format that a WAF data
plane refuses.

- A proxy validates and builds a snapshot off the connection path and swaps it in atomically. A snapshot that fails
  is rejected; the last good one keeps serving.
- A proxy is Ready only after it has applied a snapshot and bound every listener in it.
- Certificate keys and the client secrets and cookie keys of logins stay in memory. They are never cached on disk, listed, logged or counted; the proxy has a
  read-only root file system and no writable volume.
- Backends are reached through their Service ClusterIP, so pod churn behind a Service needs no new snapshot. A backend
  Service must select its pods: Services without a selector, or with
  [endpoints that are not pods they select](security-model.md#backends-are-the-pods-a-service-selects), are refused unless `gateway.tenancy.allowUnmanagedEndpoints` is set.
- Each snapshot names its Gateway (namespace, name, uid and generation). A proxy applies only snapshots of the
  Gateway it was started for, and never an older generation of it than the one in force.
- The controller verifies each proxy's server certificate against the name `<gateway uid>.gateway.<proxy SAN>`, so a
  Gateway's snapshot, keys included, only goes to that Gateway's proxies.

`Programmed=True` on a Gateway means it has an address and at least one Ready proxy pod has applied the Gateway's
current snapshot.

## Identifiers

Listener ids follow `(port, protocol)` and, for HTTP, HTTPS and TLS listeners with a hostname, the hostname, so renaming a listener
does not rebind its port. Route ids follow the route's age: when two TLS routes match a client hello equally, the
older route wins, as Gateway API requires. A `TLSRoute` has one entry for its `Terminate` listeners and one for its
`Passthrough` listeners, each with its own id, so adding a listener of one mode does not touch connections on the other.
