# Security notes for operators

General guidance for running FastWAF. Report vulnerabilities as described in `SECURITY.md`.

## Restrict who can change policy

- `FastWafPolicy` controls what is blocked and what is allowed. Grant `create`, `update` and `patch` on
  `fastwafpolicies` only to the teams that own the target routes, and limit Gateway-level policies to the platform team.
- Use `overrides` at the Gateway for settings that route owners must not weaken, such as `failureMode: failClosed`.
- Review changes to `staticRules` with action `allow`, `exclusions` and `oversizeAction: allowUninspected`: they
  reduce protection. All of them require a `comment` so reviewers see the intent.
- Restrict write access to ConfigMaps that hold specifications and rule sets in the namespaces the controller reads.

## Keep the data plane unreachable from workloads

- Keep `networkPolicy.enabled: true`, and set `networkPolicy.gatewaySelectors` to the gateway proxy pods only.
  The data-plane gRPC and forward-auth ports are internal interfaces: anything that can reach them can send calls.
- Your CNI must enforce NetworkPolicy. Confirm with a test pod that cannot reach port 9002.
- Restrict `metricsFrom` to your monitoring namespace.
- The data plane needs no egress; keep it that way. Do not grant it a service account token.

## Internal TLS

Controller to data plane traffic is mutually authenticated TLS. Prefer cert-manager with your own issuer in
production; protect the Secrets that hold the keys (restrict `get` on Secrets in `fastwaf-system`). Gateway-to-data-plane
TLS is not available in 0.1, so rely on NetworkPolicy and, where you run one, your mesh.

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
