# Console (Enterprise)

!!! note "Enterprise"
    The console is part of FastWAF Enterprise. It runs from the Enterprise image
    (`docker.io/franshub/fastwaf-enterprise`, subcommand `fastwaf console`) and needs a license that grants the
    `console` feature. The Community image has no `console` subcommand; the chart renders the console only with
    `edition: enterprise` and `console.enabled: true`.

The console is a web UI and API for the cluster it runs in, and optionally an overview of
[several clusters](#several-clusters): security events and request-id lookup, policies with their effective
settings and where each value comes from, coverage of Gateways and routes, CVE packs and virtual patches, OpenAPI
coverage, the license, and its own audit log. Users sign in with OIDC; roles come from [`FastWafConsoleAccess` objects](#who-may-do-what).

It is never in the request path. When the console is down, protection and the data plane's audit log are unchanged.

![FastWAF console overview: inspected and blocked requests, block rate, latency and health of the cluster](../assets/screens/console-overview.webp)

![FastWAF console event: why a request was blocked, step by step, and what to do next](../assets/screens/console-event.webp)

## How it fits

- **Own namespace and identity.** The console runs as its own Deployment (two replicas by default) in
  `console.namespace` (default `fastwaf-console`), with its own ServiceAccount and NetworkPolicy.
- **Read-only towards Kubernetes.** It reads policies, Gateway API objects and events; in the release namespace it may
  list pods (to find the data plane) and read ConfigMap `fastwaf-entitlements`, and `fastwaf-feed-state` when the
  [rule feed](rule-feed.md) is on. It writes nothing to the cluster and never reads the license Secret.
- **Event store.** PostgreSQL that you run (`console.database.mode: external`), or a bundled single PostgreSQL for
  trials (`trial`). Raw events can go to a GreptimeDB you run instead (`console.database.events.engine: greptimedb`);
  PostgreSQL then still holds counters, rollups and the console audit.
- **Schema migrations** run as `fastwaf console migrate` in a Helm hook Job with the schema-owner logins. The running
  console never holds those logins.
- **What each data-plane pod runs.** Every console replica asks every data-plane pod for its applied snapshot over the
  internal listener (the `Describe` call of the decision-stream plugin, console identity only) every 30 seconds:
  snapshot epoch, sequence and digest, the binding table (route → effective policy digest and contributing policies
  with generations) and, once per API model, the operation catalogue (method, path template, operation id). It never
  receives rule bodies or specification documents. The overview shows the per-pod sync state and lists pods that run
  different snapshots for more than 90 seconds; data taken from a pod names the pod and the snapshot epoch and sequence.
- **Policies with `FastWafApiSpec`, rule set, file or remote sources.** The console plans such policies with stand-ins for
  the sources it does not read (an empty OpenAPI document under the same name,
  rule sets and CVE pack references left out). Bindings, policy chains and merged settings stay exact; the answer is
  marked `approximate` and lists the stood-in sources. The operation table of such a specification comes from the pods'
  operation catalogue.
- **Policy digests** always come from the pods: rule sets, specifications and the installation's settings enter the digest,
  and the console does not have all of them. It compares the pods, and an event with the policies it ran under, by
  contributing policies and generations.

![FastWAF console events: top rules, routes, clients and reasons, and the list of decisions](../assets/screens/console-events.webp)

![FastWAF console OpenAPI coverage: operations seen in traffic and violations by class](../assets/screens/console-coverage.webp)

## The entitlement summary

The controller of both editions keeps ConfigMap `fastwaf-entitlements` in its namespace up to date, key
`summary.json`. It is the only license information the console reads. It never contains the license document,
signatures or keys.

```json
{
  "edition": "enterprise",
  "state": "Valid",
  "licenseId": "lic-0042",
  "licensee": "Example Ltd",
  "notBefore": "2026-01-01T00:00:00Z",
  "expiresAt": "2027-01-01T00:00:00Z",
  "graceDays": 30,
  "features": ["console", "export.siem"],
  "freeze": false,
  "clusterBinding": "matches",
  "controllerVersion": "0.6.0",
  "mergeCodeVersion": "3",
  "updatedAt": "2026-12-13T10:00:00Z"
}
```

| Key | Meaning |
|---|---|
| `edition` | `community` or `enterprise`: what the controller enforces now |
| `state` | `Absent`, `NotYetValid`, `Valid`, `Expiring`, `Grace`, `Frozen`, `Invalid` |
| `licenseId`, `licensee`, `notBefore`, `expiresAt`, `graceDays` | from the license; empty or `0` when unknown |
| `graceEndsAt`, `frozenSince` | present in `Grace` and `Frozen` |
| `features` | granted feature ids, sorted |
| `freeze` | Enterprise settings are frozen now ([what happens on expiry](../editions.md#what-happens-on-expiry)) |
| `clusterBinding` | `matches`, `mismatch`, `unbound`, or empty when unknown |
| `productionClusters` | `{used, limit}` when known |
| `controllerVersion` | the controller's version |
| `mergeCodeVersion` | version of the merge and lowering behaviour (below) |
| `updatedAt` | when the content last changed |

Keys may be added in later versions; readers ignore keys they do not know. Without a license the summary says
`"edition": "community", "state": "Absent"`. The leader rewrites the ConfigMap only when the content changes and
restores it within one resync interval if it is deleted or edited.

```sh
kubectl -n fastwaf-system get configmap fastwaf-entitlements -o jsonpath='{.data.summary\.json}'
```

### Merge-code version

The console computes effective settings and their provenance with the same merge code as the controller. When the
two could disagree, it refuses to show effective settings (`merge_code_skew`) rather than show something the data
plane does not enforce. `mergeCodeVersion` is a counter that changes only when merge or lowering results change, so a
console patch release keeps working with a controller of the same minor version. Upgrade the controller and the
console to the same minor version together; the chart refuses a `console.image.tag` of another minor.

## Install

1. Create the namespace and the Secrets the console uses (names are examples):

    ```sh
    kubectl create namespace fastwaf-console
    for role in collector api maintenance owner; do
      kubectl -n fastwaf-console create secret generic fastwaf-console-db-$role \
        --from-literal=username=fastwaf_$role --from-literal=password="$(openssl rand -hex 24)"
    done
    kubectl -n fastwaf-console create secret generic fastwaf-console-oidc --from-literal=client-secret=...
    ```

    Also create the Secret with the access token for the Enterprise image in this namespace, see
    [Access to the Enterprise image](../editions.md#access-to-the-enterprise-image).

    Create the matching database and logins in your PostgreSQL first; the `owner` login owns the schema.

2. Enable the console in your values:

    ```yaml
    edition: enterprise
    imagePullSecrets:
      - name: fastwaf-registry
    license:
      existingSecret: fastwaf-license
    console:
      enabled: true
      clusterName: prod-eu-1
      publicUrl: https://waf-console.example.com
      oidc:
        issuerUrl: https://idp.example.com/realms/example
        clientId: fastwaf-console
        existingSecret: fastwaf-console-oidc
      database:
        external:
          host: db.example.com
          existingSecrets:
            collector: fastwaf-console-db-collector
            api: fastwaf-console-db-api
            maintenance: fastwaf-console-db-maintenance
            owner: fastwaf-console-db-owner
      route:
        enabled: true
        parentRefs:
          - {name: internal, namespace: infra}
      networkPolicy:
        ingressFrom:
          - namespaceSelector:
              matchLabels:
                kubernetes.io/metadata.name: envoy-gateway-system
        databaseEgress:
          - to: [{ipBlock: {cidr: 203.0.113.20/32}}]
            ports: [{port: 5432, protocol: TCP}]
    ```

3. `helm upgrade --install` as usual. The migration Job runs first; the console starts once the schema exists.

The console route ships with a `FastWafPolicy` that excludes the event search and export endpoints from signature
families, because searches legitimately contain attack strings. With `controller.config.watchNamespaces`, add the
console namespace to that list so the controller picks the policy up.

All values are listed in the [Helm reference](../reference/helm-values.md#console-enterprise).

### GreptimeDB for raw events

Choose GreptimeDB when the stored volume passes a few million events a day or when month-long breakdowns must be
interactive:

```yaml
console:
  database:
    events:
      engine: greptimedb
      greptimedb:
        grpcEndpoint: greptimedb.example.com:4001
        sqlEndpoint: greptimedb.example.com:4003
        tls:
          existingSecret: fastwaf-console-greptimedb-tls
        existingSecrets:
          collector: fastwaf-console-gt-collector
          api: fastwaf-console-gt-api
          maintenance: fastwaf-console-gt-maintenance
          owner: fastwaf-console-gt-owner
```

Switching engines does not copy events: the new engine starts empty. The trial database supports only PostgreSQL.

### Trial database

`console.database.mode: trial` adds one PostgreSQL StatefulSet with a single login (`console.database.trial.existingSecret`,
keys `username` and `password`). The UI labels it "trial database". Use it for evaluation only.
The pod runs under its own ServiceAccount `fastwaf-console-db` (no token mounted), so admission policies that forbid the
`default` ServiceAccount admit it; rename it or use an existing one with `console.database.trial.serviceAccount`.

## Who may do what

Roles and their bindings are `FastWafConsoleAccess` objects in the console's namespace. The chart installs the CRD with
the console. Nobody gets in without a binding, so apply the first one after the installation:

```yaml
apiVersion: fastwaf.franshub.io/v1beta1
kind: FastWafConsoleAccess
metadata:
  name: platform
  namespace: fastwaf-console
spec:
  bindings:
    - subject: {kind: Group, name: waf-admins}
      role: admin
      global: true
    - subject: {kind: Group, name: shop-developers}
      role: viewer
      scopes: [shop]
  roles:
    - name: event-exporter
      description: Exports events for the data warehouse
      permissions: [events:read, events:export]
```

- `subject.kind` is `User` or `Group`, with the `name` the identity provider sends, or `Token`, with the id of an API token.
- A binding applies to the whole cluster (`global: true`) or to namespaces (`scopes`, or `["*"]` for every namespace).
- Built-in roles: `support`, `viewer`, `security-engineer`, `platform-engineer`, `approver`, `auditor`, `admin`. They
  cannot be redefined. The **Access** page lists their permissions.
- Several objects are merged, so teams can keep their own. A custom role is defined in one object and usable in all.
- A change takes effect within about 20 seconds, also for people who are signed in. A deleted binding ends their
  access.
- The groups of a person are read from the identity provider at sign-in and stay until the session ends: after 30 minutes
  without use (`console.session.idleMinutes`) and at the latest after 8 hours (`console.session.absoluteHours`), so that a
  person signs in once in a working day. Somebody removed from a group at the identity provider keeps its role until then.
  To end it at once, remove the binding.
- An entry that is not valid, such as a binding to an unknown role, grants nothing; the other entries apply. The
  **Access** page, the console log and the metric `fastwaf_console_access_problems` name it. While the Kubernetes API
  does not answer, the last known bindings stay.

The console only reads these objects. Whoever may write them in this namespace decides who gets into the console, so
grant that with Kubernetes RBAC as carefully as the `admin` role.

## Change approval

A person proposes a policy change in the console, another person approves it, and someone with rights in the cluster
applies it. It is off until the console has a signing key:

```sh
openssl genpkey -algorithm ed25519 -out key.pem
openssl pkey -in key.pem -pubout -out console-signing.pub
kubectl -n fastwaf-console create secret generic fastwaf-console-signing --from-file=key.pem
```

```yaml
console:
  signing:
    existingSecret: fastwaf-console-signing
```

Give `console-signing.pub` to the people and pipelines that apply changes, through a channel other than the console.

1. **Propose** (`changes:propose`): choose a policy under **Changes → New change** and either a guided edit (mode,
   threshold, paranoia level, exclusion, CVE pack) or the whole YAML. The preview shows the difference, the effective
   settings of every route before and after, computed with the controller's own merge code, and what these routes
   blocked in the last 24 hours. A policy the controller would refuse cannot be proposed. The change counts as
   *weakening* unless every difference is known to be stricter, and also when an added or removed item has the name of an
   item of another policy, or when only the order of a list changes.
2. **Approve or reject** (`changes:approve`): never the author, whatever their role. Tokens can neither propose nor
   decide, because a token does not say who used it. To approve, a person must have signed in within the last 60 minutes
   (`console.changes.approvalLoginMinutes`, `0` turns this off), so that the groups that allow it are current; the page
   offers a new sign-in. A proposal waits for 14 days.
3. **Apply** within `console.changes.approvalValidHours` (24): export the signed file and run

    ```sh
    fastwaf console change apply change-14.json --public-key console-signing.pub
    ```

    with your own kubeconfig (`--dry-run` asks the API server without storing). The command refuses a file with a wrong
    signature, an expired approval, another cluster's policy, and a policy that changed since the proposal. With GitOps,
    `fastwaf console change verify` checks the same signature and prints the manifest to commit instead.

The console then watches the policy: *applied* when the approved specification is in the cluster, *in effect* when
every data-plane pod runs it, *superseded* when the policy changed to something else. If a proposed specification
appears without an approval, the change is marked *applied without approval*.

Whoever may propose or approve changes in the namespace may also comment, up to 200 comments for each change.

Every step is a new record: proposals, comments, decisions, exports and outcomes are never edited or deleted, and the
database refuses to. The same steps are in the console's audit log. While the license is
frozen, changes cannot be proposed or approved; a change that was approved before can still be exported.

**Why a signed file.** The console has no write permission in the cluster, and approval does not add one: a console
that could write policies would be a way to switch the WAF off. The person or pipeline that applies a change already has
the right to edit the policy, and the signature shows them that two people agreed on exactly this content. Grant
`update` and `patch` on `fastwafpolicies` with RBAC only to those who apply approved changes.

## Compliance evidence

![FastWAF console compliance evidence for PCI DSS 4.0 requirement 6.4](../assets/screens/console-evidence.webp)

**Compliance evidence** (permission `evidence:read`, license feature `compliance.evidence`) reports on one cluster and a
period of up to 400 days: coverage, policy modes, rule versions, decision totals, changes with their approvals. The
facts are mapped to PCI DSS 4.0 requirement 6.4 and to the OWASP Top 10 (2021). Print it from the browser, or export it
as signed JSON (needs the signing key of [change approval](#change-approval)) and check it anywhere:

```sh
fastwaf console evidence verify fastwaf-evidence.json --public-key console-signing.pub
```

How to read it:

- Each cluster is recorded once an hour: the last report of the hour counts. *Observed in every hour* means that the
  fact held in every hourly report of the period. An hour without a report, for example while the console was down, is
  listed as a gap and counts against the period, never for it.
- What happened between two hourly reports is not visible, except decisions, which are counted continuously.
- Each PCI DSS element names what the report does not show, such as which applications are public-facing or whether
  someone investigated an alert. Requirement 6.4.3 (payment page scripts) is outside what FastWAF does.
- The OWASP table counts the rules in force per category. A category without rules says so.
- Changes and approvals are recorded in the console of their own cluster. A report another console makes about that
  cluster lists specifications that changed, without approvals.
- The signature proves which console produced the report and that nobody changed it since. An assessor decides whether
  a requirement is met.

## Several clusters

One console can show several clusters. Every cluster keeps its own console, which reports to the shared one, the hub.
Connections go only from a cluster to the hub: the hub never connects to a cluster, holds no kubeconfig and cannot
change anything there.

1. On the hub, set `console.hub.enabled: true`. The hub is an ordinary console of its own cluster as well.
2. In the hub's UI open **Clusters → Register a cluster**. This needs the `clusters:write` permission (role `admin`).
   The credential is shown once; the hub stores only its hash.
3. In the other cluster, store the credential and point its console to the hub:

    ```sh
    kubectl -n fastwaf-console create secret generic fastwaf-hub-credential --from-file=credential=./credential
    ```

    ```yaml
    console:
      federation:
        hubUrl: https://waf-hub.example.com
        existingSecret: fastwaf-hub-credential
    ```

    With `networkPolicy.enabled`, allow the connection in `console.networkPolicy.extraEgress`.

A report is sent every five minutes (`console.federation.intervalSeconds`) and holds:

- policies with mode, status, generation and digest, never their specification;
- how many route rules are enforced, monitored, pending or without a policy, and the names of those without one;
- rule set and CVE pack versions, the license state, component versions and the number of data-plane pods;
- decision totals per hour, each marked complete or not;
- the newest events since the last report, at most 500, with the client address reduced to its /24 or /48 network, also
  where it is part of the host or the path.
  Set `console.federation.events: false` to keep events in the cluster. The hub keeps them for 7 days.

**A cluster writes only as itself.** The hub takes the cluster from the credential and ignores anything in the report
that names one. A credential opens no other part of the API, and users and API tokens cannot send reports. To rotate a
credential, create a second one, install it, then revoke the first. Revoking applies to the next report; removing a
cluster revokes all its credentials.

**Silence is visible.** A cluster without a report for `console.hub.staleAfterMinutes` (15) is marked stale, its page
says that the data is old, and totals name how many clusters they cover. Hours without complete counters are never
presented as complete. When a connection was down, the next report fills in the missing hours of up to 30 days.

Reading the overview needs `clusters:read` for the whole console; events of other clusters also need `events:read`.
Namespace scopes apply only to the hub's own cluster.

## Access scope and limits

- **Namespace scope.** A role granted in some namespaces only shows the policies, routes and spec counts of those
  namespaces. In the coverage view, a route's chain names policies of other namespaces as `(other namespace)`, and a
  Gateway of another namespace appears only with the caller's routes, without its hostnames, policies or glue. Rule hit
  counts of CVE packs and virtual patches are kept for the whole cluster, so only callers with `packs:read` in every
  namespace see them.
- **Client addresses.** Without `events:client-ip` a client address is shown as its /24 or /48 network everywhere, also
  where it is part of a host, a path or another text of the event. In the breakdown by host every address is shown that
  way, and *Discovery* leaves addresses out. With `console.events.clientIp: truncated` the full address is not stored in
  any of these texts.
- **Data from the pods.** What the console reads from one data-plane pod is bounded in size and in rate. An event above
  512 KiB is left out. A pod that sends far more than its share, or has a very long backlog, is read more slowly. When its
  data goes over a hard limit, the console closes the connection to this pod, tries again after five minutes and says so in
  the log and in `fastwaf_console_ingest_over_limit_total`. Key names of one pod may take 64 MiB; the counts of names
  beyond that are stored under `(overflow)`. Other pods are not affected.
- **Sign-in.** Starting a sign-in stores nothing in the console, so there is no limit on it. When the identity provider sends
  a person back, each replica asks it for at most 64 tokens at once, at most 32 of them for one connection address; others
  wait up to 10 seconds. Behind a Gateway every client has the connection address of the Gateway. Name the addresses of the
  Gateway pods and of every other proxy in front of them, so that each client has turns of its own (8 at once) and the audit
  log has its address. List all of these proxies or none: with a part of them, everybody behind the others counts as one
  client. Only list proxies that set or extend `X-Forwarded-For`, and no network that clients are in too: they could write
  an address of their own choice:

  ```yaml
  console:
    config:
      listen:
        trustedProxies: [198.51.100.0/24]
  ```

  If a load balancer in front of them replaces the address of the client with its own, leave the setting empty.
- **Client of the identity provider.** Use a long random client secret, and a provider that accepts an authorization code only
  once.
- **Live traffic.** The page *Live traffic* shows every request as it is decided, allowed ones included, like
  [`fastwaf watch`](watch.md), and needs `events:read`. Client addresses are masked without `events:client-ip`. Nothing
  is stored. While somebody watches, each console replica with viewers keeps one stream to every data-plane pod; the page
  gets at most 200 events per second and says how many were left out. Filters cover the decision, host, path, route, client
  and country (`ZZ` is an unknown country). It counts as a live tail for the limits below, and
  opening it is in the console's audit log.
- **Discovery.** The page *Discovery* lists the endpoints that [`apiDiscovery`](../guides/api-discovery.md) recorded and the
  scripts that [`pageScripts`](../guides/page-scripts.md) saw, from all data-plane pods, and needs `specs:read` in every
  namespace. It names pods that did not answer. The lists live in the memory of the pods, so a restarted pod starts again;
  keep them with `fastwaf apis -o json` and `fastwaf scripts -o json`.
- **Live tail.** The console checks the caller's sign-in, token and permissions again about every minute and ends the
  tail when any of them is gone or the client-address visibility changed; a tail also ends after 15 minutes. The browser
  reconnects and resumes after the last event it received. One user or token may keep three tails open per replica.
- **Export.** A replica runs two exports at once; more get `429 too_many_exports`.
- **Overview.** WAF-time percentiles cover at most the last 24 hours of the selected range.
- **Payload capture.** Encrypted payload snippets (Enterprise feature `events.payloadCapture`, off by default) appear
  only when the chart sets `payloadCapture.enabled` with at least one public key, the license grants the feature and the
  route's policy sets `payloadCapture.enabled: true`. The data plane seals each snippet for the public key; the console
  stores and serves ciphertext only, at most `collector.payloadBytesPerMinute` bytes of envelopes per minute for the
  cluster (default 1 MiB; above it the event is kept and says `rate_capped`). Snippets are opened in the browser with
  the private key, which never reaches the console server; the server cannot see whether or when that happens. An event
  that says `no_key` comes from a policy whose `keyId` the data plane's configuration does not hold.
- **Mask key.** The Secret in `console.events.maskKey.existingSecret` must hold at least 32 random bytes, for example
  `head -c 48 /dev/urandom | base64`; the console refuses to start with a shorter one.

## Troubleshooting

| Symptom | Cause |
|---|---|
| API answers `license_required` | no `fastwaf-entitlements` ConfigMap yet (controller not leading), or the license does not grant `console` |
| effective settings show `merge_code_skew` | console and controller run different merge code: align their versions |
| overview says the per-pod sync state needs the data-plane identity | the console runs without `tls.collector` (no collector, no `Describe`) |
| overview shows data-plane pods in drift | pods run different snapshots: a rollout in progress, or a pod that cannot receive snapshots (see `fastwaf_snapshot_*` metrics and the controller's `Programmed` condition) |
| console pods restart with "the console schema is not migrated" | the migration Job has not run or failed: `kubectl -n fastwaf-console logs job/fastwaf-console-migrate` |
| live tail answers `429 too_many_streams` | the user or token already has three tails open on that replica, or the replica's limit of 200 tails is reached |
| console pods fail with `events.maskKeyFile: ... at least 32 random bytes` | the mask key Secret is too short: create a new one with at least 32 random bytes |
| a cluster stays at "no report yet" or turns stale | the reporting console logs why: `401` means the credential is unknown, expired or revoked, `404` that `console.hub.enabled` is off there; also check the egress rule |
| `helm install` fails before any pod starts | `fastwaf console migrate` could not reach the database, or a referenced Secret is missing in the console namespace |
