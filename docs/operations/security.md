# Security notes for operators

General guidance for running FastWAF. Report vulnerabilities as described in `SECURITY.md`.

## Restrict who can change policy

- `FastWafPolicy` controls what is blocked and what is allowed. Grant `create`, `update` and `patch` on
  `fastwafpolicies` only to the teams that own the target routes, and limit Gateway-level policies to the platform team.
- Use `overrides` at the Gateway for settings that route owners must not weaken, such as `failureMode: failClosed`.
  A route attached to several Gateways or listeners keeps the `overrides` of every parent, and the controller denies
  a route whose parents' `overrides` conflict (see [Routes with several parents](../concepts/merging.md#routes-with-several-parents)).
  Limit who may create Gateways of FastWAF-covered classes, and use `allowedRoutes` on platform Gateways.
- Review changes to `staticRules` with action `allow`, `exclusions` and `oversizeAction: allowUninspected`: they
  reduce protection. All of them require a `comment` so reviewers see the intent.
- Grant write access to `fastwafapispecs` and `fastwafrulesets` only to the teams that own the policies using them.
- Only platform administrators may write the cluster-scoped `FastWafInstallation`: it changes the settings of every team.
  No role in the chart that a tenant could get grants write access to it.
- Install FastWAF in a namespace of its own and keep other workloads and their users out of it. The controller keeps the last
  good policies and their specifications there in ConfigMaps. With `edition: enterprise`
  the controller stores the accepted Enterprise settings of each policy in a ConfigMap named after the policy's uid,
  so its Role allows ConfigMap updates and deletes in that namespace.

## Keep the data plane unreachable from workloads

- Keep `networkPolicy.enabled: true`, and set `networkPolicy.gatewaySelectors` to the gateway proxy pods only.
  The data-plane gRPC and forward-auth ports are internal interfaces: anything that can reach them can send calls.
- Your CNI must enforce NetworkPolicy. Confirm with a test pod that cannot reach port 9002.
- Restrict `metricsFrom` to your monitoring namespace.
- The data plane needs no egress; keep it that way. Do not grant it a service account token.

## Internal TLS

Controller to data plane traffic is mutually authenticated TLS. Prefer cert-manager with your own issuer in
production; protect the Secrets that hold the keys (restrict `get` on Secrets in `fastwaf-system`). The gateway-to-data-plane
connection can be protected with mutual TLS as well; see [TLS between the gateway and the data plane](gateway-tls.md).
Keep NetworkPolicy on in either case.

## Client address

Rate limits, CIDR rules and the audit log use one resolved client address. FastWAF never trusts client-sent
forwarding headers unless you name the proxies that write them. Configure this in one place, and check
`request.clientIpSource` in the audit log after a change. See [Client IP](../concepts/client-ip.md).

## Internal listener identities

The internal listener (9444) accepts a fixed set of client identities, and each method on it is declared for exactly
one of them:

| Identity | Trusted through | Methods |
|---|---|---|
| controller | the CA in `tls.snapshot.caFile` and the exact SAN `tls.snapshot.controllerSan` | snapshot delivery |
| console (Enterprise, off unless configured) | the CA in `tls.snapshot.console.caFile` and the exact SAN `tls.snapshot.console.san` | the read-only decision stream and the description of what the pod runs |

Every call is authorized before any service sees it: the client chain must verify against the CA of the identity the
method is declared for, on its own, and the leaf certificate must carry that identity's SAN. CAs are told apart by
their keys, never by their names, so a certificate issued by one identity's CA never passes as the other identity,
whatever names it carries. Methods that no service declared are denied, and every outcome is counted in
`fastwaf_peer_rpc_total`; alert on `result="denied"`.

- Give each identity its own CA. The data plane refuses to start when the console CA shares a key with the controller
  CA, and, with the console identity configured, when the controller CA file holds more than one certificate or the
  console CA file more than two (current and previous, for rotation).
- Keep the console CA out of the release namespace's issuers, and the controller CA out of the console's namespace.
  Only the public CA certificates cross namespaces.
- A change of a CA file is picked up within the reload interval; the open streams of that identity are closed and
  reconnect under the new trust.
- The console identity only reads. Snapshot delivery stays with the controller identity, and the data plane enforces
  traffic the same way whether or not a console is connected.

## The audit log

The audit log never contains request values, but it contains paths without query, client addresses, host names and
parameter names. Treat it as sensitive operational data, with access control and a retention period that fits your policy.
Do not run test mode outside a test environment.

## Failure mode

Decide per route whether `failOpen` is acceptable; the default `failClosed` is safer. Alert on
`fastwaf_failure_mode_applied_total`, `fastwaf_unmapped_requests_total` and a growing `fastwaf_snapshot_age_seconds`.

## Images and supply chain

Pin images by digest (`image.digest`). Pods run as a non-root user, with a read-only root filesystem, all capabilities
dropped, the default seccomp profile and no shell, under the restricted Pod Security Standard.

## Block responses

Block responses do not name the rule or the product. Keep it that way in custom `blockResponse` bodies; put the
request id in the body (`{requestId}`) so support can look the request up.

## Updates

Keep FastWAF, the CRS rule set and your gateway up to date; subscribe to release announcements and see
[Upgrades](upgrades.md).
