# FastWAF Helm chart

Installs FastWAF, a web application firewall for Kubernetes Gateway API: the leader-elected
controller and the data plane (ext_proc / ext_authz on 9002, forward-auth on 8081) as two
Deployments from one image, the `FastWafPolicy` CRD, RBAC, NetworkPolicies, internal mTLS and
optional Prometheus Operator and Grafana objects. An installation that only serves FastWAF's own
Gateways leaves the data plane out with `dataplane.enabled: false`, see [FastWAF Gateway](#fastwaf-gateway).

| Property | Value |
|---|---|
| Chart version | 0.6.0 |
| App version | 0.6.0 |
| Kubernetes | 1.33 or newer (the three newest minors are tested) |
| Gateway API | v1.7 (standard; experimental for GRPCRoute features) |
| Gateways | Envoy Gateway 1.10, kgateway 2.5, Istio 1.32, Traefik v3 |

## Install on a clean cluster

1. Gateway API CRDs:

   ```sh
   kubectl apply --server-side -f https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.7.0/standard-install.yaml
   ```

2. A gateway, for example Envoy Gateway, and a Gateway for the application namespace:

   ```sh
   helm install eg oci://docker.io/envoyproxy/gateway-helm --version v1.10.0 \
     --namespace envoy-gateway-system --create-namespace
   kubectl create namespace shop
   kubectl apply -f - <<'EOF'
   apiVersion: gateway.networking.k8s.io/v1
   kind: GatewayClass
   metadata:
     name: eg
   spec:
     controllerName: gateway.envoyproxy.io/gatewayclass-controller
   ---
   apiVersion: gateway.networking.k8s.io/v1
   kind: Gateway
   metadata:
     name: shop-gateway
     namespace: shop
   spec:
     gatewayClassName: eg
     listeners:
       - name: http
         protocol: HTTP
         port: 80
         hostname: shop.example.com
   EOF
   ```

3. FastWAF, allowing only the Envoy Gateway proxies to call the data plane:

   ```sh
   helm install fastwaf oci://ghcr.io/frans-hub-io/charts/fastwaf --version 0.6.0 --namespace fastwaf-system --create-namespace \
     --set-json 'networkPolicy.gatewaySelectors=[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"envoy-gateway-system"}},"podSelector":{"matchLabels":{"app.kubernetes.io/managed-by":"envoy-gateway"}}}]'
   kubectl -n fastwaf-system rollout status deployment/fastwaf-controller
   kubectl -n fastwaf-system rollout status deployment/fastwaf-dataplane
   ```

   Data-plane pods become Ready only after the leader controller has pushed the first snapshot.

4. A policy for the Gateway:

   ```sh
   kubectl apply -f - <<'EOF'
   apiVersion: fastwaf.franshub.io/v1beta1
   kind: FastWafPolicy
   metadata:
     name: shop-baseline
     namespace: shop
   spec:
     targetRefs:
       - group: gateway.networking.k8s.io
         kind: Gateway
         name: shop-gateway
     defaults:
       mode: monitor
   EOF
   kubectl -n shop get fastwafpolicies
   ```

   The controller writes the gateway glue (for Envoy Gateway an `EnvoyExtensionPolicy` and a
   `ClientTrafficPolicy`) next to the policy and reports `Accepted` and
   `fastwaf.franshub.io/Programmed` in the policy status.

## CVE rule packs

The controller installs the CVE rule packs of its version as `FastWafRuleSet` objects in
the release namespace. A pack is a set of virtual patches for one product: its rules run before
routing, block on a single hit, and are not affected by exclusions, signature families, type-aware
scanning, the anomaly threshold, `x-fastwaf-skip-signatures` or a static `allow`. Pack rules never
expire; a pack update replaces them. The documentation page `docs/concepts/cve-packs.md` explains
them in full.

The packs shipped with FastWAF are on by default and their rules block: every FastWafPolicy and the
baseline policy for unmapped requests apply every installed pack, with no reference in the policy and no
ReferenceGrant.

Turn packs off for the installation:

- `cvePacks.packs.<pack>.enabled: false` does not install one pack;
- `cvePacks.packs.<pack>.action: Log` keeps a pack but only logs its hits;
- `cvePacks.default: false` stops applying the packs by default (policies can still reference
  them with `virtualPatchRefs`);
- `cvePacks.install: false` installs no pack and applies none by default.

To use a newer pack than your version ships, set `cvePacks.source: external`: the controller then writes no packs, and
you keep the labelled `FastWafRuleSet` objects of the release namespace yourself, made from a
[rule pack release](https://github.com/frans-hub-io/fastwaf/blob/main/docs/operations/releases.md#rule-pack-releases):

```sh
tar -xzf fastwaf-rules-1.2.0.tar.gz
fastwaf migrate config-maps --file fastwaf-rules-1.2.0/cve \
  --namespace fastwaf-system --default-packs | kubectl apply --server-side --force-conflicts -f -
```

The packs installed before the switch stay until you replace them. `cvePacks.source: builtin` (the default) lets the
controller install and update its own packs.

Turn packs off for one policy (a more specific level replaces the value, Gateway `overrides` win):

```yaml
apiVersion: fastwaf.franshub.io/v1beta1
kind: FastWafPolicy
metadata:
  name: shop-api
  namespace: shop
spec:
  targetRefs:
    - group: gateway.networking.k8s.io
      kind: HTTPRoute
      name: shop-api
  defaults:
    virtualPatchDefaults: false
```

`virtualPatchOverrides.disabledPacks: [strapi]` turns a whole pack off for the policy;
`virtualPatchOverrides.disabledRules: [strapi-0002]` turns off one rule. A Gateway policy keeps a
pack on for every route with `overrides: {mode: enforce-known, virtualPatchOverrides: {enforcedPacks:
[strapi]}}`; route policies then cannot turn it off. A policy can also name a
pack explicitly with `virtualPatchRefs` (for example a pack kept in the policy's namespace); an explicit
reference wins over the installed pack with the same name. Policies that reference the installed
packs from other namespaces need a ReferenceGrant; list their namespaces in
`cvePacks.referenceGrantNamespaces` and the chart renders one. The policy status lists the packs that
apply with their versions and `source: default` or `source: explicit`
(`status.virtualPatchPacks`) and carries the condition `fastwaf.franshub.io/VirtualPatchPacks`.

## Edition

`edition: community` (default) runs `docker.io/franshub/fastwaf`; `edition: enterprise` runs
`image.enterpriseRepository` (`docker.io/franshub/fastwaf-enterprise`). Both use the same tag
(`image.tag`, default the chart `appVersion`) and an optional `image.digest`.

The Enterprise image is in a private repository. Store the access token that comes with your license in
a Secret (user name `franshub`) and name it in `imagePullSecrets`:

```sh
read -rs FASTWAF_TOKEN
kubectl -n fastwaf-system create secret docker-registry fastwaf-registry \
  --docker-server=https://index.docker.io/v1/ --docker-username=franshub --docker-password="$FASTWAF_TOKEN"
unset FASTWAF_TOKEN
```

With the console, create the same Secret in `console.namespace` too.

The Enterprise license is never part of the chart. Create the Secret yourself and point the chart
at it:

```sh
kubectl -n fastwaf-system create secret generic fastwaf-license --from-file=license.json=./license.json
helm upgrade fastwaf oci://ghcr.io/frans-hub-io/charts/fastwaf --version 0.6.0 -n fastwaf-system --reset-then-reuse-values \
  --set edition=enterprise --set license.existingSecret=fastwaf-license \
  --set 'imagePullSecrets[0].name=fastwaf-registry'
```

The controller reads the Secret through the API (a Role allows `get` on that one name only); it is
not mounted into any pod and the data plane never sees it. Without the Secret the Enterprise image
behaves exactly as Community.

Encrypted payload capture (Enterprise feature `events.payloadCapture`) is off unless three things
hold: `payloadCapture.enabled` with at least one public key in the values, a license that grants
the feature, and a policy that sets `payloadCapture.enabled: true`. The chart renders the keys into
the controller configuration (which checks them and a policy's `keyId`) and into the data-plane
configuration (which seals snippets for them); private keys never go into the cluster. Get a public
key from a P-256 key pair: `openssl pkey -in key.pem -pubout -outform DER | tail -c 65 | base64 -w0`.

## Console (Enterprise)

The console is part of FastWAF Enterprise: `fastwaf console serve` in the Enterprise image, rendered only with
`edition: enterprise` and `console.enabled: true` (off by default). It never sits in the request path; with the
console down, protection and the audit log are unchanged. See the
[console operations page](https://github.com/frans-hub-io/fastwaf/blob/main/docs/operations/console.md) for what it does.

What the chart renders:

| Object | Namespace | Content |
|---|---|---|
| Deployment, Service `fastwaf-console` | console | `fastwaf console serve`; port 8080 (API and UI), 9090 (admin: `/healthz`, `/readyz`, `/metrics`) |
| ServiceAccount `fastwaf-console` | console | reads the Kubernetes API, writes nothing |
| ClusterRole `fastwaf-console` | cluster | get/list/watch on FastWafPolicies, Gateways, HTTPRoutes, GRPCRoutes, GatewayClasses, ReferenceGrants and events |
| Role `fastwaf-console` | release | pods list/watch (data-plane discovery); get on ConfigMap `fastwaf-entitlements` only |
| Role `fastwaf-console-collector` | console | its collector Lease (`fastwaf-console-collector`) |
| ConfigMap `fastwaf-console-config` | console | `console.yaml` |
| Job `fastwaf-console-migrate` (Helm hook) | console | `fastwaf console migrate` with the schema-owner logins, which the running console never mounts |
| NetworkPolicies | console, release | see below |
| HTTPRoute and `FastWafPolicy` `fastwaf-console` | console | with `console.route.enabled` |
| StatefulSet and Service `fastwaf-console-db` | console | with `console.database.mode: trial` |
| ServiceAccount `fastwaf-console-db` | console | with `console.database.mode: trial`; the trial database pod runs under it and mounts no token (`console.database.trial.serviceAccount`) |

Secrets are only referenced: create the database logins, the OIDC client secret and the other Secrets in the console
namespace before installing. With `createNamespace: false` (default) the namespace must exist too, and the migration
Job runs before the release's objects (`pre-install`, `pre-upgrade`). With `createNamespace: true` the release creates
the namespace and the Job runs after it (`post-install`, `post-upgrade`); create the Secrets right after the namespace
appears, and do not use `helm install --wait` for that first install, because the console is not ready until the
schema exists. The trial database migrates from an init container of the console instead of a Job.

The console reads the controller's entitlement summary, ConfigMap `fastwaf-entitlements` in the release namespace,
written by the controller of either edition (`edition: community` without a license). It refuses to show effective
settings when its merge-code version differs from the `mergeCodeVersion` there. It needs a license that grants
`console`.

Console identity on the internal port 9444 (`console.tls.mode`): the collector presents a client certificate from a
CA dedicated to the console (Secret `fastwaf-console-collector-tls` in the console namespace); the public CA
certificate goes to ConfigMap `fastwaf-console-ca` in the release namespace for the data plane, and the data-plane
serving CA to ConfigMap `fastwaf-dataplane-ca` in the console namespace. The data-plane pods mount
`fastwaf-console-ca`, accept the collector SAN on 9444 (`tls.snapshot.console`) and turn on the decision stream
(`plugins.decision-stream`, sized by `console.ingest`). `helm` generates both certificates and keeps them across
upgrades (renewal inside `renewBeforeDays`, the previous CA stays in the bundle); with `tls.internal.mode: helm` the
chart generates the data-plane certificate in the same release, so the console gets the data-plane CA (and the collector
is configured) on the very first install; with `certManager` or `existingSecrets` the CA is read from the data-plane
Secret, which does not exist before the first install: set `console.tls.dataPlaneCaBundle` or run `helm upgrade` once
the Secret exists (the install notes say so); `certManager` keeps a
chart-generated CA key pair in Secret `fastwaf-console-ca` behind a CA Issuer in the console namespace that issues
the collector Certificate; `existing` takes your Secret and CA bundle. The console's ServiceAccount has no access to
the controller CA or any TLS Secret in the release namespace. With `gateway.enabled` the console also collects from the
proxies of FastWAF's own Gateways; the CA of their certificates is in the same ConfigMap as `gateway-ca.crt`.

## Internal mTLS (controller to data plane, port 9444)

The leader controller pushes snapshots to every data-plane pod over gRPC with mutual TLS. The
controller certificate carries the DNS SAN `fastwaf-controller.<namespace>.svc` (the data plane
accepts no other client identity); the data-plane certificate carries
`fastwaf-dataplane.<namespace>.svc`. Both binaries re-read the certificate files every 60 seconds,
so renewals need no restart.

| `tls.internal.mode` | What the chart does |
|---|---|
| `auto` (default) | `certManager` when the cluster serves `cert-manager.io/v1`, otherwise `helm` |
| `certManager` | a self-signed Issuer bootstraps two namespace CAs (ECDSA P-256, `caDuration`): `fastwaf-controller-ca` issues the controller certificate and nothing else, `fastwaf-internal-ca` issues the data-plane certificate (`duration`, `renewBefore`). The controller certificate is for client authentication only, the data-plane certificate for server authentication only. Set `certManager.issuerRef` to issue the data-plane certificate from your own Issuer or ClusterIssuer instead; it must fill `ca.crt` in the Secret (CA and Vault issuers do). The controller certificate always comes from `fastwaf-controller-ca` |
| `helm` | Helm generates each leaf certificate together with its own ECDSA CA, which signs that one certificate; the CA private key is not stored. Each Secret holds `tls.crt`, `tls.key` and its CA as `ca.crt`. On upgrades the chart reads the Secrets back (`lookup`) and keeps them; a certificate and its CA are reissued by the first upgrade within `helm.renewBeforeDays` of the certificate's expiry (default validity 730 days) |
| `existingSecrets` | you provide two `kubernetes.io/tls` Secrets with `tls.crt`, `tls.key`, the SANs above and, as `ca.crt`, the CA that issued that Secret's certificate. Issue the controller certificate from a CA that issues no other certificate |

Each side trusts only the CA of the other side: the data plane mounts `ca.crt` of the controller Secret
and accepts a client certificate only if that CA issued it and it carries the controller SAN; the
controller mounts `ca.crt` of the data-plane Secret to verify the data planes. When the CA a data-plane
pod trusts for the controller changes, the pod closes its open snapshot streams and the controller
reconnects with the new certificate; a stream also ends when the controller certificate expires. A
data-plane pod refuses a controller whose epoch is more than 1024 above the highest epoch it has seen
(epochs grow by one per leader change); restarting the pod clears that.

`helm template` and GitOps tools that render without cluster access cannot `lookup`, so `helm`
mode would issue new certificates (and CAs) on every render, and the rendered Secrets would carry
the private keys into the rendered output. Use `certManager` or `existingSecrets` there.
When the CA changes, both sides pick up the new files within about two minutes (kubelet Secret
sync plus the 60-second poll); snapshot delivery pauses for that window while data planes keep
serving their last snapshot.

### Gateway TLS

`tls.gateway.enabled: true` serves the data-plane listeners 9002 (gRPC: ext_proc, ext_authz) and 8081
(HTTP: forward auth) over TLS 1.2/1.3 and, with `clientAuth: required` (default), only accepts
connections that present a certificate signed by the gateway CA. One gateway CA signs the data-plane
server certificate and every client certificate; it is separate from the internal controller and
data-plane CAs.

| Mode | What the chart renders |
|---|---|
| `certManager` | chart-owned self-signed CA (`Issuer`, CA `Certificate`, CA `Issuer`) in the release namespace unless `certManager.issuerRef` is set; `Certificate` `fastwaf-dataplane-gateway` (Secret `fastwaf-dataplane-gateway-tls`) and one client `Certificate` (Secret `clientSecretName`) in the release namespace and in each `clientSecretNamespaces` entry. Namespaces outside the release namespace need `issuerRef.kind: ClusterIssuer` (the render fails otherwise); cert-manager issues `ca.crt` only for CA-type issuers |
| `helm` | Secret `fastwaf-gateway-ca` (CA certificate and key, release namespace), the server Secret and the client Secrets in the release namespace and every `clientSecretNamespaces` entry, all signed by that CA. Existing Secrets are reused through `lookup` on `helm upgrade` while the CA is unchanged, the names match and more than `renewBeforeDays` remain; `helm template` and GitOps tools without cluster access issue new certificates on every render, as for `tls.internal` |
| `existingSecret` | nothing; the server Secret is yours, and so are the client Secrets in every namespace that needs one |

The server certificate covers `fastwaf-dataplane`, `.<namespace>`, `.<namespace>.svc` and
`.<namespace>.svc.<clusterDomain>` (`controller.config.dataPlane.clusterDomain`, default
`cluster.local`) and is mounted on the data plane at `/etc/fastwaf/gateway-tls`; the chart forces the
data-plane `tls.gateway` settings and the controller `dataPlane.tls` settings, so neither can be set
through `dataplane.config` or `controller.config`. The data plane reloads the files when they change.
`networkPolicy.gatewaySelectors` still limits who can connect to 9002 and 8081.

Where the client Secret has to be, per gateway:

| Gateway | Client Secret |
|---|---|
| Envoy Gateway | release namespace (referenced by the `Backend` or by `EnvoyProxy.spec.backendTLS.clientCertificateRef`) |
| kgateway | release namespace (`BackendConfigPolicy` in the data-plane namespace) |
| Istio | every namespace with an Istio gateway pod (`clientSecretNamespaces`) |
| Traefik | every route namespace with a FastWAF Middleware (`clientSecretNamespaces`) |

Envoy Gateway only serves the `Backend` API when it is enabled in its own Helm values:
`config.envoyGateway.extensionApis.enableBackend: true`. Enable it first, then set
`tls.gateway.envoyGateway.backend: true`: the chart renders the `Backend` (`type: KubernetesService`, CA, SNI,
client certificate, ALPN `h2`) and the controller points the `EnvoyExtensionPolicy` at it. The Backend CRD is
installed with Envoy Gateway even when the API is disabled, so `auto` cannot tell whether Envoy Gateway accepts a
`Backend`; an `EnvoyExtensionPolicy` that references a disabled `Backend` is not programmed. With `false` the
controller references the Service and warns that TLS must come from a `BackendTLSPolicy` and
`EnvoyProxy.spec.backendTLS.clientCertificateRef`.

### Client IP

`dataplane.config.clientIp` decides which address FastWAF treats as the client: `trustedProxies`
(CIDRs, at most 64), `trustedHops` (0 to 16), `header` (`xForwardedFor`, `forwarded`, `xRealIp`,
`custom` with `customHeader`), `proxyProtocol` and per-gateway overrides under `gateways`
(`envoy-gateway`, `kgateway`, `istio`, `traefik`, `external-auth`). By default no client-supplied header is
trusted. See [client IP](../../../docs/concepts/client-ip.md).

## NetworkPolicy

`networkPolicy.enabled: true` (default) renders one policy per component.

Data plane:

- ingress on 9002 and 8081 from `networkPolicy.gatewaySelectors` (NetworkPolicy peers). The list is
  required while `networkPolicy.enabled` is true: the install fails with a clear message when it is
  empty, so the data plane is never open to every namespace by accident. Set it to the namespaces
  and pod labels of your gateway proxies;
- ingress on 9090 (`/readyz`) from the same `gatewaySelectors`: the generated glue configures active
  health checks on `/readyz` for Envoy Gateway proxies, and without this rule every data-plane host
  fails its health check and Envoy load-balances in panic mode. The port also has `/metrics`, so the
  gateways can read the metrics of the data plane;
- ingress on 9444 only from the controller pods;
- ingress on 9090 (metrics, health) from `networkPolicy.metricsFrom`; kubelet probes are not
  subject to NetworkPolicy in common CNIs;
- no egress; with `networkPolicy.otelEgress`, `networkPolicy.valkeyEgress` or `networkPolicy.scanEgress` set, those rules plus DNS.

Controller:

- ingress on 9090, and with `gateway.enabled` on 9091, only from `networkPolicy.metricsFrom`;
- egress to the data plane on 9444, and with `gateway.enabled` to the gateway proxies on 9444;
- egress to the API server on `kubeApiPorts` (443, 6443): to `kubeApiCIDRs` when set, otherwise
  to any address on those ports. Set the CIDRs to the endpoint addresses of the `kubernetes`
  Service (`kubectl get endpointslices -n default -l kubernetes.io/service-name=kubernetes`).
  NetworkPolicy matches the port of those endpoints, after Service translation, not the
  Service port 443: when the endpoint slice shows another port (some distributions and virtual
  clusters serve the API on 8443), add it to `kubeApiPorts`, or the controller cannot reach the
  API and logs connection errors. CNIs that model the API server as a special entity (for
  example Cilium's `kube-apiserver` entity) may need a CNI-specific policy instead;
- egress to DNS (`networkPolicy.dnsSelector`, default kube-dns in `kube-system`; set it when the
  cluster DNS pods carry other labels or run in another namespace), to data-plane pods on 9444,
  `otelEgress` and `controllerExtraEgress` (for Enterprise URL, Git or OCI sources).

With the console (Enterprise):

- console pods: ingress on 8080 from `console.networkPolicy.ingressFrom` (required), 9090 from
  `networkPolicy.metricsFrom`; egress to the API server (as for the
  controller), DNS, data-plane pods on 9444 in the release namespace, the trial database, and
  `console.networkPolicy.databaseEgress` and `extraEgress`;
- data plane: one more policy, `fastwaf-dataplane-console`, admits 9444 from pods that match both the console
  namespace and the console pod labels (one peer element, so both must match);
- the migration Job: DNS and `databaseEgress` only; the trial database: 5432 from console pods only, no egress.

The CNI must enforce NetworkPolicy; on clusters without enforcement the policies are inert.

## Security defaults

Both pods run under the restricted Pod Security Standard: `runAsNonRoot: true`, UID and GID
65532, `fsGroup: 65532`, `seccompProfile: RuntimeDefault`, `allowPrivilegeEscalation: false`,
`privileged: false`, `capabilities.drop: [ALL]`, `readOnlyRootFilesystem: true`, no host
namespaces or hostPath volumes, CPU and memory requests and limits, liveness `/healthz` and
readiness `/readyz` probes on 9090 (with `gateway.enabled` the controller's readiness probe is on 9091, see
[FastWAF Gateway](#fastwaf-gateway)), `enableServiceLinks: false`. These are fixed, not values.

The data plane has its own ServiceAccount with `automountServiceAccountToken: false` and no RBAC
binding. The controller RBAC is the set its envtest exercises:

| Scope | Rules |
|---|---|
| ClusterRole | Gateway API gatewayclasses and referencegrants get/list/watch; namespaces get on `kube-system` (cluster id); namespaces get/list/watch (labels for listener `allowedRoutes` selectors; with `watchNamespaces` only those namespaces by name); events.k8s.io events create/patch; fastwafinstallations get/list/watch and status patch (no role of the chart writes the object) |
| ClusterRole, only without `watchNamespaces` | gateways, httproutes, grpcroutes, fastwafpolicies, fastwafapispecs and fastwafrulesets get/list/watch; gateways/status and the status of these kinds patch; httproutes patch only with `traefik.routeAttachment: patch` or `controller.allowRoutePatch`; glue objects (below) |
| Role `fastwaf-controller-watch`, each of `watchNamespaces` | the same read and status rules, per namespace |
| Role `fastwaf-controller-glue`, each glue namespace (with `watchNamespaces`) | policy and Gateway glue objects (below) without the data-plane kinds; `envoyfilters` is left out in `istio.rootNamespace` unless `glueNamespaces` lists it |
| Role (release namespace) | leases create, get/update on the lease name; pods list/watch (data-plane discovery); configmaps get/list/watch/create, update/delete only on `fastwaf-controller-state`, `fastwaf-license-state`, `fastwaf-entitlements` and `fastwaf-last-good-0` … `fastwaf-last-good-63`; fastwafrulesets get/list/watch/create/patch/delete (the installed CVE rule packs); referencegrants create, update/patch/delete only on `fastwaf-glue`, `fastwaf-glue-2` … `fastwaf-glue-64`; with `watchNamespaces` also the data-plane glue kinds (kgateway backendconfigpolicies, Istio destinationrules) |
| Role, Enterprise only | secrets get/list/watch on the license Secret name; configmaps update/delete (the accepted Enterprise subsets `fastwaf-ee-accepted-<policy uid>` cannot be named in RBAC; the controller only updates or deletes ConfigMaps it finds by the `fastwaf.franshub.io/state=accepted-subset` label) |

Glue objects are get/list/watch/create/update/patch/delete, per gateway unless
`controller.config.gateways.<gateway>` is `off`: Envoy Gateway envoyextensionpolicies,
clienttrafficpolicies, backendtrafficpolicies; kgateway gatewayextensions, trafficpolicies,
listenerpolicies, backendconfigpolicies; Istio envoyfilters, destinationrules; Traefik middlewares.

With `controller.config.watchNamespaces`, glue is written in the namespaces of policies and of
the Gateways they target. `controller.config.glueNamespaces` lists them (default: the watched
namespaces); a namespace missing from it gets no write rights, and policies whose glue belongs
there report `ApplyFailed`. Every glue object carries `fastwaf.franshub.io/installation`
(`controller.config.installationId`, default: the release namespace); the controller deletes
leftover glue only when the label carries its own id.

## Monitoring

`metrics.serviceMonitor.enabled` scrapes `/metrics` on port 9090 of both Services, and with `gateway.enabled` also
on port 9091 of the controller;
`metrics.prometheusRule.enabled` adds alerts (no leader, data plane without controller stream,
snapshot apply failures, data planes out of sync, caught panics, shedding for
`metrics.prometheusRule.sheddingFor`, gateway extensions that fail open, policies not accepted, policies accepted but
not programmed, data-plane memory above `memoryHighRatio` of its limit and, with `edition: enterprise`, a license that
expires within `licenseExpiringDays`; every alert and its `for` value is in
[Observability](../../../docs/operations/observability.md#alerts)). The memory alert needs cAdvisor and
kube-state-metrics series;
`metrics.dashboard.configMap` ships a Grafana dashboard ConfigMap labelled for the Grafana
sidecar (`grafana_dashboard: "1"`). Allow Prometheus in `networkPolicy.metricsFrom`.

## CRDs and upgrades

The CRD is rendered from `files/crds/` (a copy of `deploy/crds/`, kept in sync by
`scripts/sync-chart-crds.sh` and checked by `scripts/chart-check.sh`) when `crds.install` is true,
so `helm upgrade` updates it. With `crds.keep: true` (default) it carries
`helm.sh/resource-policy: keep`, so `helm uninstall` leaves the CRD and all policies in place.
Set `crds.install: false` when CRDs are managed elsewhere.

An upgrade keeps the capacity of the data plane (`maxUnavailable: 0`) and stops every Pod of the old controller before
it starts the new ones (`maxUnavailable: 100%`, `maxSurge: 0`); controller and data plane may differ by one minor version during an upgrade. Run one installation per cluster: the controller name and
the cluster-scoped RBAC objects are fixed.

Glue written before the `fastwaf.franshub.io/installation` label existed is re-labelled on the
first reconcile after an upgrade. Glue that is no longer wanted when the upgraded controller
starts keeps no label and is not removed automatically; find it with
`kubectl get <kind> -A -l 'app.kubernetes.io/managed-by=fastwaf,!fastwaf.franshub.io/installation'`.

## FastWAF Gateway

`gateway.enabled: true` installs FastWAF Gateway: the controller Deployment `fastwaf-controller` then runs
`fastwaf gateway controller`, which is the WAF controller and the gateway controller in one process. The gateway
controller implements Gateway API `HTTPRoute`, `GRPCRoute`, `TLSRoute`, `TCPRoute` and `UDPRoute`. The chart adds the
GatewayClass `gateway.className`, the CRDs `FastWafBrokerPolicy`, `FastWafListenerPolicy`, `FastWafListenerOverride`,
`FastWafRoutePolicy` and `FastWafProxyConfig`, and RBAC bound to the controller's ServiceAccount. The controller provisions one proxy
Deployment and Service per Gateway of the class in the release namespace. Nothing of it is rendered while `gateway.enabled` is false. Concepts and
references: [FastWAF Gateway](../../../docs/gateway/index.md); tenancy settings: [Security model](../../../docs/gateway/security-model.md).

| Key | Default | Description |
|---|---|---|
| `gateway.enabled` | `false` | run the gateway controller in the controller pods, and install its GatewayClass, CRDs and RBAC |
| `gateway.className` | `fastwaf` | name of the GatewayClass (`controllerName: fastwaf.franshub.io/gateway`) |
| `gateway.namespaces` | `[]` (required when enabled) | namespaces whose Gateways may reference certificate Secrets and client CA ConfigMaps, and whose `FastWafRoutePolicy` objects may reference login Secrets; the controller may `get` Secrets and ConfigMaps by name only there (no list or watch). A Gateway in another namespace still works without TLS Terminate listeners |
| `gateway.tenancy.namespaceSelector` / `namespaces` / `allNamespaces` | `{}` / `[]` / `false` | namespaces whose Gateways of the class are accepted: those matching the selector (empty: labelled `fastwaf.franshub.io/gateway-class=<className>`), those listed, or every namespace. Others get `Accepted=False` with reason `NamespaceNotAllowed` |
| `gateway.tenancy.maxGatewaysPerNamespace` | `8` | accepted Gateways of FastWAF classes per namespace, oldest first; the rest get `LimitExceeded` |
| `gateway.tenancy.maxRoutesPerNamespace` / `maxBackendRefsPerRoute` / `maxSnapshotObjects` | `64` / `16` / `4096` | per-Gateway budgets; a route over one gets `Accepted=False` with reason `LimitExceeded` and the rest of the Gateway still builds |
| `gateway.tenancy.allowUnmanagedEndpoints` | `false` | accept backend Services without a selector or with EndpointSlices the EndpointSlice controller does not manage |
| `gateway.tenancy.identityProviderCIDRs` | `[]` | ranges, besides public addresses, where the proxies may ask for the signing keys and tokens that a `FastWafRoutePolicy` names |
| `gateway.tenancy.proxyMaxima.replicas` / `cpu` / `memory` / `serviceTypes` | `10` / `4` / `4Gi` / `[ClusterIP]` | the most a `FastWafProxyConfig` may ask for; an empty `cpu` or `memory` is no maximum |
| `gateway.parametersRef.name` / `namespace` | empty | the `FastWafProxyConfig` the GatewayClass names; the namespace defaults to the release namespace |
| `gateway.crds.install` | `true` | render the five gateway CRDs (with `crds.keep`, they carry `helm.sh/resource-policy: keep`) |
| `gateway.proxy.replicas` | `2` | proxy replicas per Gateway (rollouts drain one old pod at a time) |
| `gateway.proxy.serviceType` | `LoadBalancer` | `LoadBalancer` (Gateway address from `status.loadBalancer`) or `ClusterIP` (the ClusterIP becomes the Gateway address) |
| `gateway.proxy.limits.maxConnections` / `maxConnectionsPerSource` | `10000` / `256` | default connection caps per listener and proxy pod (1 to 1 000 000; per source at most the total); a `FastWafListenerPolicy` overrides them per Gateway or listener |
| `gateway.proxy.limits.udpMaxSessions` / `udpMaxSessionsPerSource` / `udpIdleTimeoutMs` | `10000` / `64` / `30000` | default UDP session caps per listener and proxy pod, and the idle timeout (1 s to 1 h) |
| `gateway.proxy.limits.udpMaxUnconfirmedSessions` | `0` | default cap of UDP sessions without a two-way exchange yet, per listener and proxy pod (1 to `udpMaxSessions`); `0` means a quarter of `udpMaxSessions`, at least 1. When full, a new session closes an unconfirmed one of the source that holds the most of them |
| `gateway.proxy.limits.maxSilentConnectionsPerSource` | `16` | default number of silent connections (no byte in either direction yet) one source (IPv4 address or IPv6 /64) may hold per listener and proxy pod (1 to 1 000 000); a new one beyond it closes the source's oldest silent connection once that has been silent for 2 s. Raise it when many clients share one address |
| `gateway.proxy.limits.maxMemoryPercentPerSource` | `25` | default share of a proxy's memory budget, in percent, that one client address (IPv6 per /64) of the HTTP and HTTPS listeners may hold with its connections, requests and unread responses (1 to 100); a request that needs more gets 503. 100 sets no limit |
| `gateway.proxy.limits.socketBufferBytes` | `32768` | default `SO_SNDBUF` and `SO_RCVBUF` of accepted client sockets and upstream TCP sockets, and `SO_RCVBUF` of UDP session upstream sockets (4096 to 4 194 304); the kernel doubles it, so 32768 gives 64 KiB per buffer. Kernel buffers are bounded, not reserved from the proxy memory budget |
| `gateway.proxy.limitMaxima.*` | the CRD bounds; `udpReplyRatio` `3`, `udpReplyAllowanceBytes` `4096`, `socketBufferBytes` `32768`, `maxSilentConnectionsPerSource` and `udpMaxUnconfirmedSessions` `1000000` | highest values a `FastWafListenerPolicy` may set (`maxConnections`, `maxConnectionsPerSource`, `idleTimeoutMs`, `writeStallTimeoutMs`, `maxSilentConnectionsPerSource`, `maxMemoryPercentPerSource`, `socketBufferBytes`, `udpMaxSessions`, `udpMaxSessionsPerSource`, `udpMaxUnconfirmedSessions`, `udpIdleTimeoutMs`, `udpMaxDatagramBytes`, `udpReplyRatio`, `udpReplyAllowanceBytes`, `http2MaxConcurrentStreams`, `http2StreamWindowBytes`, `http2ConnectionWindowBytes`, `http2MaxFrameBytes`, `httpHeaderBytes`, `httpCacheBytes`, `http3MaxConnections`); a policy above one is `Invalid`, with the field and the maximum in the message. Only the platform can allow larger socket buffers or a higher UDP reply ratio and allowance. The `limits` defaults must not exceed them; the chart refuses to render otherwise |
| `gateway.proxy.resources` | 250m/256Mi, 2 CPU/1Gi | proxy containers; the memory budget for connections is 70 % of the memory limit |
| `gateway.proxy.nodeSelector` / `tolerations` / `affinity` | empty | proxy pods |
| `gateway.networkPolicy.monitoringSelectors` | `[]` | NetworkPolicy peers allowed to scrape the proxies on 9090 |
| `gateway.alerts.snapshotStaleSeconds` | `600` | `FastWafGatewaySnapshotStale` fires when a proxy has had no controller confirmation of its snapshot for this long (at least 60) |
| `gateway.alerts.certExpiringDays` | `14` | `FastWafGatewayCertificateExpiring` fires when a listener certificate expires within this many days |
| `gateway.alerts.overrideActiveFor` | `1h` | `FastWafGatewayListenerOverride` fires when a listener has been under a `FastWafListenerOverride` for this long |
| `gateway.tls.existingSecrets.controller` / `ca` | `""` | the controller's client certificate Secret (`tls.crt`, `tls.key`, `ca.crt`) and the CA Secret (`tls.crt`, `tls.key`) that signs it and each Gateway's proxy certificate, for the mTLS on 9444; set both or neither; empty = generated by Helm |
| `gateway.tls.proxyCertificates.validityDays` / `renewBeforeDays` | `365` / `30` | the per-Gateway proxy certificates the controller issues (Secret `fwgw-<hash>-tls`) |
| `gateway.tls.helm.caValidityDays` / `certValidityDays` / `renewBeforeDays` | `3650` / `730` / `180` | generated certificates, reused across upgrades while valid |

### The controller with the gateway

The `controller.*` values apply to the one controller Deployment. Raise `controller.resources` with `gateway.enabled`:
one process keeps the caches of both controllers. The gateway controller follows the leader election of the WAF
controller.

| Port | Serves |
|---|---|
| 9090 (`admin`) | WAF controller: `/metrics`, `/healthz` (the liveness probe), `/readyz` |
| 9091 (`gateway-admin`) | gateway controller: `/metrics`, `/healthz`, `/readyz` (the readiness probe: it fails while a CRD the gateway controller needs is missing) |

### Gateways only

`dataplane.enabled: false` is for an installation that only serves FastWAF's own Gateways. It renders no data-plane
Deployment, Service, ServiceAccount, autoscaler, PodDisruptionBudget, NetworkPolicy, configuration or alerts, and
`networkPolicy.gatewaySelectors` is not needed. The integrations with other gateways
(`controller.config.gateways.*`) are turned off. The internal certificate of the data plane is still issued, because
the controller loads its CA; with `tls.internal.mode: existingSecrets` both Secrets are still required.

The chart refuses to render `dataplane.enabled: false` without `gateway.enabled`, or together with
`tls.gateway.enabled`, `controller.allowRoutePatch`, `controller.config.traefik.routeAttachment: patch` or a
`controller.config.gateways.*` set to `on`.

The gateway proxies take the values of the data plane that concern inspection: `dataplane.config`,
`dataplane.distributedRateLimits`, `siem.destinations`, `payloadCapture`, `otel` and the console, with the Secrets and the
egress rules they need. The configuration is in ConfigMap `fastwaf-gateway-proxy-config`; a change replaces the proxies
one after another.
These values apply with `dataplane.enabled: false` too.

The chart binds no role to `FastWafListenerOverride`. It ships the ClusterRole `fastwaf-gateway-override-editor`
for the people who may switch a listener to `Observe` or `Passthrough`; bind it per namespace:

```sh
kubectl -n iot create rolebinding gateway-override-editors \
  --clusterrole=fastwaf-gateway-override-editor --group=platform-admins
```

The alerts are rendered with `metrics.prometheusRule.enabled`. The chart does not scrape the proxies;
[Gateway metrics](../../../docs/gateway/reference/metrics.md) has a `PodMonitor` for them.

## Values

| Key | Default | Description |
|---|---|---|
| `edition` | `community` | `community` or `enterprise`; selects the image repository |
| `image.repository` | `docker.io/franshub/fastwaf` | Community image |
| `image.enterpriseRepository` | `docker.io/franshub/fastwaf-enterprise` | Enterprise image |
| `image.tag` | `""` | defaults to the chart `appVersion`; `latest` is rejected |
| `image.digest` | `""` | `sha256:<hex>`, appended as `@digest` |
| `image.pullPolicy` | `IfNotPresent` | |
| `imagePullSecrets` | `[]` | Secrets of type `kubernetes.io/dockerconfigjson`, as `- name: <secret>`; used by every pod, also by the gateway proxies. They must exist in the release namespace and, with the console, in `console.namespace`. Needed for the Enterprise image |
| `controller.replicas` | `2` | leader-elected; followers only keep caches warm |
| `controller.resources` | 100m/256Mi requests, 1 CPU/1Gi limits | with `gateway.enabled` the same pod also runs the gateway controller: allow more memory. The default is not raised for you |
| `controller.config` | `{}` | controller configuration (contract 10.2), validated by the schema: `controllerName`, `watchNamespaces`, `glueNamespaces`, `installationId`, `maxTenantBodyBytes`, `dataPlane.clusterDomain`, `gateways.{envoyGateway,kgateway,istio,traefik}` (`auto`, `on`, `off`), `traefik.routeAttachment`, `istio.rootNamespace`, `targetConditions`, `unmapped.action`, `sources` (`fileRoot`, `fileSourcesSharedDirs`, `maxSpecBytes`, `maxConcurrentLargeImports`, `remote`), `leaderElection`, `logFormat`, `reconcile`. Listen addresses, TLS paths, data-plane Service and selector and the license Secret are set by the chart |
| `controller.allowRoutePatch` | `false` | grant the controller `patch` on HTTPRoutes, so that a `FastWafInstallation` can choose `traefik.routeAttachment: patch` |
| `controller.config.glueNamespaces` | `[]` (= `watchNamespaces`) | with `watchNamespaces` only: namespaces that get glue write rights (policy namespaces and the namespaces of their Gateways); rejected without `watchNamespaces` |
| `controller.config.istio.rootNamespace` | `istio-system` | Istio mesh root namespace; `envoyfilters` rights there only when `glueNamespaces` lists it |
| `controller.config.installationId` | `""` (= release namespace) | value of the `fastwaf.franshub.io/installation` label on glue; leftover glue is deleted only with this id |
| `controller.config.maxTenantBodyBytes` | `4194304` (4 MiB) | ceiling for how far a route-level policy raises the shared Gateway buffer (Envoy Gateway ClientTrafficPolicy, kgateway ListenerPolicy) when the Gateway's own policy sets no `overrides.bodyLimits.maxBodyBytes`; a route-level policy asking for more gets `Programmed=False`, reason `BufferLimitTooSmall`, and keeps its own body limit in the data plane |
| `controller.config.sources.fileSourcesSharedDirs` | `[]` | directories under `fileRoot` that policies of every namespace may read (see `controller.specVolumes`) |
| `controller.config.sources.remote` | see [remote sources](../../../docs/concepts/remote-sources.md#controller-configuration) | Enterprise `url`, `git` and `oci` sources: `allowHttp`, `allowedCIDRs`, `credentialSecrets`, timeouts, refresh bounds, `maxGitPackBytes`. With `edition: enterprise`, `credentialSecrets` renders the Role `fastwaf-controller-sources` with `get` on exactly these Secrets in the release namespace |
| `controller.specVolumes` | `[]` | `{name, path, source}`: `source` is one Kubernetes volume source, mounted read-only at `<sources.fileRoot>/<path or name>` for `file` spec sources. A policy in namespace `shop` reads only paths that start with `shop/` (so mount the namespace's specs with `path: shop`) and the directories in `sources.fileSourcesSharedDirs` |
| `controller.extraEnv` | `[]` | extra environment variables (for example `RUST_LOG`) |
| `controller.podAnnotations`, `podLabels`, `nodeSelector`, `tolerations`, `affinity`, `priorityClassName`, `serviceAccount.annotations` | empty | |
| `controller.topologySpreadConstraints` | `[]` | empty = spread over nodes and zones (`ScheduleAnyway`) |
| `dataplane.enabled` | `true` | `false` installs no shared data plane, for installations that only serve FastWAF's own Gateways; needs `gateway.enabled`, see [FastWAF Gateway](#fastwaf-gateway) |
| `dataplane.replicas` | `2` | used only with `dataplane.autoscaling.enabled: false`; a PodDisruptionBudget `minAvailable: 1` is rendered from 2 replicas (from `minReplicas` when autoscaling is on) |
| `dataplane.resources` | 500m/512Mi requests, 2 CPU/1Gi limits | keep the memory limit above `snapshot.objectCacheBytes` (512 MiB by default) plus compiled policies; a pod with the CRS at PL1 and varied real traffic settles at about 300 MiB resident (see docs/operations/sizing.md) |
| `dataplane.config` | `{}` | data-plane configuration (contract 10.2): `grpc`, `http`, `adapters.order`, `snapshot.{objectCacheBytes,maxObjectBytes,noSnapshotAction}`, `audit`, `testMode`, `shutdown.drainSeconds`, `clientIp`, `rateLimits.{maxKeysPerLimit,maxKeys}`, `logFormat` |
| `dataplane.distributedRateLimits.enabled` | `false` | Enterprise: rate limits with `distributed: true` count over all pods in a Valkey or Redis server |
| `dataplane.distributedRateLimits.url` | `""` | `redis://` or `rediss://` URL without credentials |
| `dataplane.distributedRateLimits.username` | `""` | ACL user name |
| `dataplane.distributedRateLimits.passwordSecret`, `.caSecret`, `.keySecret` | `{}` | `name` and `key` of Secrets in the release namespace: password, CA certificates (PEM), and at least 32 random bytes that hide addresses and identities in counter names (`keySecret` is required) |
| `dataplane.distributedRateLimits.keyPrefix` | `fastwaf:rl` | prefix of the counter names |
| `dataplane.distributedRateLimits.timeoutMillis` | `20` | how long a request waits for the server before the pod counts on its own (1 to 1000) |
| `dataplane.autoscaling.enabled` | `true` | the autoscaler owns the replica count; `false` uses `dataplane.replicas` |
| `dataplane.autoscaling.mode` | `cpu` | `cpu`: HorizontalPodAutoscaler on CPU (needs only metrics-server). `keda`: KEDA `ScaledObject` on the data plane's saturation signals from Prometheus. `prometheusAdapter`: HorizontalPodAutoscaler on `Pods` metrics served by Prometheus Adapter. The latency modes are recommended; see [Sizing](https://github.com/frans-hub-io/fastwaf/blob/main/docs/operations/sizing.md#autoscaling) |
| `dataplane.autoscaling.minReplicas` / `maxReplicas` | `2` / `10` | |
| `dataplane.autoscaling.targetCPUUtilizationPercentage` | `70` | mode `cpu`; in the other modes only with `cpuBackstop: true`. Relative to the CPU request, so up to 1000 is accepted |
| `dataplane.autoscaling.targetMemoryUtilizationPercentage` | `0` | `0` disables the memory metric (every mode) |
| `dataplane.autoscaling.cpuBackstop` | `false` | adds the CPU metric to `keda` and `prometheusAdapter`; it also scales up, so set the target near the CPU limit (for example 360 with a 500m request and a 2 CPU limit) |
| `dataplane.autoscaling.saturation.target` | `0.7` | saturation ratio per pod (`fastwaf_busy_seconds_total` / `fastwaf_cpus`) |
| `dataplane.autoscaling.admissionDelay` | on, p95 0.01 s, boost up to 2 | `enabled`, `quantile`, `targetSeconds`, `maxBoost`: while that quantile of `fastwaf_admission_delay_seconds` is above `targetSeconds`, the saturation counts up to `maxBoost` times (mode `keda`; for `prometheusAdapter` the same lives in the adapter rule) |
| `dataplane.autoscaling.wafTime` | off, p99 ≤ 0.025 s | `keda` only: a trigger on `fastwaf_request_duration_seconds` |
| `dataplane.autoscaling.requestsPerPod` | off, 1000 | `keda` only: a trigger on requests per second per pod |
| `dataplane.autoscaling.window` | `1m` | rate window of the queries; at least four scrape intervals |
| `dataplane.autoscaling.selector` | `""` | label matchers of the queries; empty = `namespace="<release namespace>",pod=~"fastwaf-dataplane-.+"` |
| `dataplane.autoscaling.behavior` | up: +100 % or +2 pods per 15 s, no window; down: 1 pod or 10 % per minute after 300 s | HorizontalPodAutoscaler `behavior`, also passed to the HPA that KEDA creates |
| `dataplane.autoscaling.keda.serverAddress` | `""` | Prometheus query endpoint (required for `keda`) |
| `dataplane.autoscaling.keda.authModes` / `authenticationRef` | `""` | KEDA authentication for Prometheus (a `TriggerAuthentication` name) |
| `dataplane.autoscaling.keda.pollingInterval` | `15` | seconds |
| `dataplane.autoscaling.keda.fallback` | 3 failures, `currentReplicasIfHigher` | while Prometheus cannot be read, keep the current replicas (at least `minReplicas`); `failureThreshold: 0` disables the fallback |
| `dataplane.autoscaling.prometheusAdapter.saturationMetric` | `fastwaf_saturation` | custom-metric name your adapter rule exposes (the rule is in the sizing guide) |
| `dataplane.service.annotations` | `{}` | |
| `dataplane.extraEnv`, `podAnnotations`, `podLabels`, `nodeSelector`, `tolerations`, `affinity`, `topologySpreadConstraints`, `priorityClassName`, `serviceAccount.annotations` | empty | as for the controller |
| `tls.internal.mode` | `auto` | `auto`, `certManager`, `helm`, `existingSecrets` |
| `tls.internal.certManager.issuerRef` | `{}` | your Issuer (`name`, `kind`, `group`); empty = chart-managed CA |
| `tls.internal.certManager.caDuration` / `duration` / `renewBefore` | `87600h` / `2160h` / `720h` | |
| `tls.internal.helm.caValidityDays` / `certValidityDays` / `renewBeforeDays` | `3650` / `730` / `180` | |
| `tls.internal.existingSecrets.controller` / `dataplane` | `""` | Secret names for `existingSecrets` mode |
| `tls.gateway.enabled` | `false` | TLS (mTLS by default) on the data-plane listeners 9002 and 8081 |
| `tls.gateway.mode` | `auto` | `auto` (cert-manager when its API is served, else `helm`), `certManager`, `helm`, `existingSecret` |
| `tls.gateway.existingSecret` | `""` | `existingSecret` mode: server Secret in the release namespace with `tls.crt`, `tls.key`, `ca.crt` (the CA of the gateway client certificates and of the server certificate) |
| `tls.gateway.clientAuth` | `required` | `required`, `optional` (connections without a client certificate are accepted, presented certificates are verified), `none` (server authentication only) |
| `tls.gateway.clientSans` | `[]` | exact DNS SANs a gateway client certificate must carry (up to 16); empty = `[fastwaf-gateway-client]` (the name of the client certificates the chart issues) in `helm` and `certManager` modes, and no SAN check with `existingSecret` |
| `tls.gateway.listeners` | `[grpc, http]` | listeners served over TLS: `grpc` (9002, ext_proc and ext_authz), `http` (8081, forward auth) |
| `tls.gateway.clientSecretName` | `fastwaf-gateway-client` | name of the client Secret (`tls.crt`, `tls.key`, `ca.crt`) |
| `tls.gateway.clientSecretNamespaces` | `[]` | namespaces besides the release namespace that get the client Secret; not used with `existingSecret` |
| `tls.gateway.certManager.issuerRef` | `{}` | your issuer for the server and client certificates; empty = chart-owned self-signed CA Issuer in the release namespace; a `ClusterIssuer` is required with `clientSecretNamespaces` |
| `tls.gateway.certManager.caDuration` / `duration` / `renewBefore` | `87600h` / `2160h` / `720h` | |
| `tls.gateway.helm.caValidityDays` / `certValidityDays` / `renewBeforeDays` | `3650` / `730` / `180` | |
| `tls.gateway.envoyGateway.backend` | `false` | render the Envoy Gateway `Backend` the controller points `EnvoyExtensionPolicy` at: `true`, `false`, or `auto` (when the `gateway.envoyproxy.io/v1alpha1/Backend` CRD is served, which does not prove the API is enabled) |
| `tls.gateway.istio.mode` | `mutual` | `mutual` (gateway client certificate) or `istioMutual` (mesh mTLS; set `listeners: [http]` or terminate in the mesh) |
| `tls.gateway.istio.gatewayServiceAccounts` | `[]` | ServiceAccounts (`name`, `namespace`) of the Istio gateway pods that may read the client Secret; renders a Role (`get`, `list`, `watch` on Secrets) and RoleBinding in each namespace. Istio refuses to serve `credentialName` to a gateway ServiceAccount that cannot read the Secret (for a Gateway API `Gateway` named `edge` the ServiceAccount is `edge-istio`) |
| `networkPolicy.enabled` | `true` | |
| `networkPolicy.gatewaySelectors` | `[]` (required when `networkPolicy.enabled`) | peers allowed on 9002/8081 |
| `networkPolicy.metricsFrom` | `[]` | peers allowed on 9090 |
| `networkPolicy.kubeApiCIDRs` | `[]` | API server CIDRs for controller egress |
| `networkPolicy.kubeApiPorts` | `[443, 6443]` | |
| `networkPolicy.dnsSelector` | kube-dns in `kube-system` | DNS peer for egress |
| `networkPolicy.otelEgress` | `[]` | egress rules (`to`, `ports`) to the OTLP collector of `otel.endpoint`, all components (plus DNS for the data plane and the gateway proxies); needed for OTLP export while `networkPolicy.enabled` |
| `networkPolicy.siemEgress` | `[]` | egress rules of the data plane to the SIEM destinations; DNS is allowed with them |
| `networkPolicy.feedEgress` | `[]` | egress rules of the rule feed Job to the feed source, besides DNS and the Kubernetes API; empty: port 443 on public addresses and on `feed.source.allowedCIDRs` |
| `networkPolicy.valkeyEgress` | `[]` | egress rules (`to`, `ports`) from the data plane to the server of `dataplane.distributedRateLimits`; required with it while `networkPolicy.enabled` |
| `networkPolicy.scanEgress` | `[]` | egress rules (`to`, `ports`) from the data plane and the gateway proxies to the scanner of `fileScan`; required with it while `networkPolicy.enabled` |
| `networkPolicy.controllerExtraEgress` | `[]` | extra controller egress rules |
| `license.existingSecret` | `""` | Enterprise license Secret (default name `fastwaf-license`) |
| `license.key` | `license.json` | key in that Secret |
| `siem.destinations` | `[]` | Enterprise: up to 8 SIEM destinations of the data plane; see [SIEM export](../../../docs/operations/siem-export.md) |
| `siem.clusterName` | `""` | cluster name in exported events (default `console.clusterName`) |
| `feed.enabled` | `auto` | the [rule feed](../../../docs/operations/rule-feed.md): signed CVE rule packs, checked every six hours. `auto`: on while the built-in packs are installed; `false` turns it off |
| `feed.schedule` | | cron expression of the checks; empty: every six hours at a time made from the release name and namespace |
| `feed.source.oci`, `feed.source.url` | `ghcr.io/frans-hub-io/fastwaf-feed:stable`, empty | where the feed is; `url` is used when set. Also `existingSecret`, `credentials`, `customCa` and `allowedCIDRs` |
| `feed.publicKey` | | PEM key the feed is signed with; empty: the key of the FransHub feed |
| `feed.stagingHours` | `24` | hours a new rule counts before it blocks |
| `feed.virtualPatches` | on | `enabled`, and per pack `enabled`, `action`, `version` |
| `feed.ipReputation` | off | Enterprise: an IP reputation list from a feed of your own |
| `payloadCapture.enabled` | `false` | Enterprise: encrypted payload capture for policies that opt in (`payloadCapture.enabled` in the policy, feature `events.payloadCapture`); needs at least one key |
| `payloadCapture.keys` | `[]` | up to 8 recipient public keys: `publicKey` (uncompressed P-256 point, base64), `label`, `namespaces` (policies of these namespaces may use the key; empty = all) |
| `payloadCapture.activeKey` | `""` | key id used when a policy names no `keyId` (default: the first key) |
| `payloadCapture.perPodPerSecond` | `5` | snippets each data-plane pod seals per second at most (1–50) |
| `metrics.serviceMonitor.enabled` / `interval` / `scrapeTimeout` / `labels` | `false` / `30s` / `10s` / `{}` | |
| `metrics.prometheusRule.enabled` / `labels` / `disconnectedFor` / `sheddingFor` | `false` / `{}` / `10m` / `5m` | `sheddingFor`: how long a data-plane pod must shed requests before `FastWafShedding` fires |
| `metrics.prometheusRule.policyNotProgrammedFor` | `15m` | how long a policy may stay `Accepted` without `Programmed` before `FastWafPolicyNotProgrammed` fires |
| `metrics.prometheusRule.memoryHighRatio` / `memoryHighFor` | `0.85` / `15m` | `FastWafDataPlaneMemoryHigh`: working set of the data-plane container above this fraction of its memory limit (0 to 1) for this long |
| `metrics.prometheusRule.licenseExpiringDays` / `licenseExpiringFor` | `30` / `1h` | `FastWafLicenseExpiring` (rendered only with `edition: enterprise`): the license expires within this many days |
| `metrics.dashboard.configMap` / `labels` / `annotations` | `false` / `grafana_dashboard: "1"` / `{}` | |
| `challenge.existingSecret` | `""` | Secret with the entry `key`: the keys that sign [browser challenges](../../../docs/guides/bot-protection.md), one per line, the active one first; without it the chart makes one |
| `fileScan.address` | `""` | `host:port` of the [scanner of uploaded files](../../../docs/guides/file-scan.md); empty: none |
| `fileScan.engine`, `fileScan.service` | `clamav`, `avscan` | `clamav`, or `icap` with the name of the ICAP service |
| `fileScan.timeoutSeconds`, `fileScan.maxConcurrent` | `10`, `8` | longest time for the files of one request, and requests per pod whose files are scanned at the same time |
| `geo.countryDatabase`, `geo.networkDatabase` | `""` | files in `geo.volume` with the country and the autonomous system of addresses (MMDB format) for [country and network rules](../../../docs/guides/geo.md) |
| `geo.volume` | `{}` | volume source with these files, as in a pod (`image`, `persistentVolumeClaim`, ...); mounted read-only into the data-plane and gateway proxy pods |
| `geo.reloadSeconds` | `60` | how often the pods check the files for a change |
| `webhooks.secrets` | `[]` | Secrets of the release namespace with the secrets of [signed webhooks](../../../docs/guides/webhooks.md); mounted read-only into the data-plane and gateway proxy pods |
| `otel.endpoint` | `""` | OTLP collector (`OTEL_EXPORTER_OTLP_ENDPOINT`) for traces and logs of both components, for example `http://otel-collector.observability.svc:4317`; empty turns OTLP export off and no `OTEL_*` variable is set. See [Observability](../../../docs/operations/observability.md#otlp-traces-and-logs) |
| `otel.protocol` | `grpc` | `grpc` or `http/protobuf` (`OTEL_EXPORTER_OTLP_PROTOCOL`); with `http/protobuf` the components append `/v1/traces` and `/v1/logs` to the endpoint |
| `otel.traces` / `otel.logs` | `true` / `true` | export that signal; `false` sets `OTEL_TRACES_EXPORTER=none` or `OTEL_LOGS_EXPORTER=none` |
| `otel.sampler` / `otel.samplerArg` | `""` / `""` | `OTEL_TRACES_SAMPLER` and its argument; empty keeps the default `parentbased_always_on` (follow the gateway's sampled flag, sample requests without `traceparent`). For example `parentbased_traceidratio` with `"0.1"` |
| `otel.resourceAttributes` | `""` | `OTEL_RESOURCE_ATTRIBUTES`, for example `deployment.environment=prod`; `service.name` defaults to `fastwaf-dataplane`, `fastwaf-controller` and `fastwaf-gateway-proxy` |
| `otel.headers.existingSecret` / `key` | `""` / `headers` | Secret key holding `OTEL_EXPORTER_OTLP_HEADERS` (`name=value,name2=value2`, values percent-encoded), for collector credentials |
| `otel.tls.existingSecret` / `caKey` / `clientCertificate` | `""` / `ca.crt` / `false` | Secret mounted at `/etc/fastwaf/otel-tls` for an `https://` endpoint: `caKey` is trusted in addition to the system roots (`OTEL_EXPORTER_OTLP_CERTIFICATE`); `clientCertificate: true` presents `tls.crt` and `tls.key` (mutual TLS) |
| `crds.install` / `crds.keep` | `true` / `true` | |
| `cvePacks.install` | `true` | install CVE rule packs as `FastWafRuleSet` objects in the release namespace |
| `cvePacks.source` | `builtin` | `builtin`: the controller installs and updates the packs of its version; `external`: you keep the labelled objects yourself |
| `cvePacks.default` | `true` | apply every installed pack to every policy and to the baseline policy; `false` applies packs only through `virtualPatchRefs` (also off when `cvePacks.install` is `false`) |
| `cvePacks.packs.<pack>.enabled` | `true` for the shipped packs (`atlassian`, `drupal`, `geoserver`, `gitlab`, `liferay`, `litellm`, `magento`, `nextjs`, `spring`, `strapi`, `struts`, `vite`, `wordpress`) | install the pack (it then applies by default); an unknown name fails the install |
| `cvePacks.packs.<pack>.action` | `Block` | `Log` makes every rule of the pack only log; `Block` keeps each rule's shipped stage (rules shipped in `count` stay in `count`) |
| `cvePacks.referenceGrantNamespaces` | `[]` | namespaces whose policies may reference the installed packs; renders a ReferenceGrant when not empty |
| `console.enabled` | `false` | Enterprise console (see [Console](#console-enterprise)); needs `edition: enterprise` |
| `console.namespace` / `createNamespace` | `fastwaf-console` / `false` | the console's own namespace (must differ from the release namespace); `createNamespace` renders it |
| `console.clusterName` / `environment` / `publicUrl` | `""` / `production` / `""` | cluster name shown in the console and its audit (required); `production` or `nonProduction`; public URL (required with OIDC) |
| `console.image.tag` / `digest` | `""` / `""` | empty = the chart image; a tag must share major.minor with the chart `appVersion` |
| `console.replicas` / `resources` | `2` / 250m/384Mi requests, 1 CPU/1Gi limits | a PodDisruptionBudget `minAvailable: 1` is rendered from 2 replicas |
| `console.config` | `{}` | merged into `console.yaml` (for example `links`, `audit`, `rollups`, `auth.session`); the keys the chart derives cannot be overridden |
| `console.oidc.issuerUrl` / `clientId` / `existingSecret` | `""` | OIDC sign-in; the Secret holds key `client-secret` |
| `console.staticTokens.existingSecret` | `""` | Secret with key `tokens` (static API tokens for automation) |
| `console.database.mode` | `external` | `external` (your PostgreSQL) or `trial` (one bundled PostgreSQL, labelled "trial database", not for production) |
| `console.database.external.host` / `port` / `name` / `sslMode` / `caConfigMap` | `""` / `5432` / `fastwaf_console` / `verify-full` / `""` | `caConfigMap`: ConfigMap with key `ca.crt` for `verify-*` |
| `console.database.external.existingSecrets.{collector,api,maintenance,owner}` | `""` | one Secret per login (keys `username`, `password`); `owner` is mounted only into the migration Job |
| `console.database.trial.existingSecret` / `storage` / `storageClassName` / `image` / `runAsUser` / `resources` | `""` / `10Gi` / `""` / `docker.io/library/postgres:18-alpine` / `70` / 100m/256Mi, 1 CPU/1Gi | trial database; the Secret (keys `username`, `password`) is required |
| `console.database.trial.serviceAccount.create` / `name` / `annotations` | `true` / `""` / `{}` | ServiceAccount of the trial database pod (token never mounted); empty `name` is `fastwaf-console-db`; with `create: false` set `name` to an existing ServiceAccount in the console namespace |
| `console.database.events.engine` | `postgres` | `postgres` or `greptimedb` (raw events in a GreptimeDB you run; PostgreSQL stays required for everything else) |
| `console.database.events.greptimedb.grpcEndpoint` / `sqlEndpoint` / `database` | `""` / `""` / `fastwaf_console` | `host:port` of the gRPC ingester (4001) and the PostgreSQL-wire SQL endpoint (4003) |
| `console.database.events.greptimedb.tls.existingSecret` | `""` | Secret with `ca.crt`, `tls.crt`, `tls.key`; empty = plain |
| `console.database.events.greptimedb.existingSecrets.{collector,api,maintenance,owner}` | `""` | all four or none (GreptimeDB without authentication) |
| `console.tls.mode` | `auto` | console identity on 9444: `auto` (`certManager` when cert-manager is installed, else `helm`), `helm`, `certManager`, `existing` |
| `console.tls.existingSecret` / `caBundle` | `""` | `existing` mode: the collector certificate Secret and the PEM of its dedicated CA |
| `console.tls.dataPlaneCaBundle` | `""` | PEM of the CA that issues the data-plane serving certificate; empty = the CA of the certificate the chart generates (`tls.internal.mode: helm`), else read from the data-plane TLS Secret, which exists from the second `helm upgrade` on |
| `console.tls.gatewayCaBundle` | `""` | PEM of the CA that signs the certificates of the gateway proxies; empty = the CA the chart generates, else read from `gateway.tls.existingSecrets.ca`, which exists from the second `helm upgrade` on |
| `console.tls.helm.caValidityDays` / `certValidityDays` / `renewBeforeDays` | `3650` / `365` / `60` | |
| `console.events.retentionDays` / `byteBudget` / `clientIp` | `30` / `""` / `full` | 7–90 days; bytes (empty = the store default); `full` or `truncated` |
| `console.events.maskKey.existingSecret` | `""` | Secret with key `mask-key` (at least 32 random bytes; the console refuses a shorter one), so all replicas mask client addresses alike |
| `console.ingest.globalEventsPerSecond` | `500` | per cluster, shared across data-plane pods |
| `console.ingest.payloadBytesPerMinute` | `1Mi` | sealed payload envelope bytes the collector stores per minute for the cluster (at most 16Mi; above it the event is kept and says `rate_capped`) |
| `console.ingest.perPodEventsPerSecond` / `ringBytes` | `100` / `16Mi` | the data-plane decision stream that feeds the console (`plugins.decision-stream`, on whenever the console is): events admitted per pod per second, and the ring buffer size (1Mi to 1Gi, an integer or a `Ki`/`Mi`/`Gi` quantity) |
| `console.route.enabled` / `parentRefs` / `hostnames` | `false` / `[]` / `[waf-console.example.com]` | HTTPRoute to the console behind your Gateway |
| `console.route.policy.enabled` | `true` | a `FastWafPolicy` for that route that excludes the event search and export endpoints from signature families (searches carry attack strings) |
| `console.hub.enabled` / `staleAfterMinutes` | `false` / `15` | accept the reports of registered clusters; minutes without a report until a cluster shows as stale |
| `console.federation.hubUrl` / `existingSecret` / `caConfigMap` | `""` | console this cluster reports to; Secret with key `credential` issued there; CA with key `ca.crt` for a private CA |
| `console.federation.intervalSeconds` / `events` | `300` / `true` | time between reports; also send recent events, with masked addresses |
| `console.signing.existingSecret` | `""` | Secret with key `key.pem` (Ed25519 private key, PKCS#8 PEM) that signs approved changes; empty: change approval is off |
| `console.changes.approvalValidHours` | `24` | hours an approved change may be applied, 1 to 168 |
| `console.changes.approvalLoginMinutes` | `60` | a person approves a change only within this time after signing in, 0 to 1440; `0` turns this off |
| `console.session.idleMinutes` | `30` | a session without a request ends after this time, 1 to 1440 |
| `console.session.absoluteHours` | `8` | a session ends after this time in any case, 1 to 168 |
| `console.git.mappings` | `[]` | repositories of the policies, for links |
| `console.networkPolicy.ingressFrom` | `[]` (required when `networkPolicy.enabled`) | peers allowed on 8080 (your Gateway pods) |
| `console.networkPolicy.databaseEgress` / `extraEgress` | `[]` | egress rules to PostgreSQL and GreptimeDB; other egress (OIDC issuer, hub console) |
| `console.migration.backoffLimit` / `activeDeadlineSeconds` / `resources` | `3` / `600` / 100m/128Mi, 500m/256Mi | the migration Job |
| `console.extraEnv`, `podAnnotations`, `podLabels`, `nodeSelector`, `tolerations`, `affinity`, `topologySpreadConstraints`, `priorityClassName`, `serviceAccount.annotations` | empty | as for the controller |

YAML 1.1 reads unquoted `on` and `off` as booleans; the chart accepts both spellings in
`controller.config.gateways`, but quoting (`"off"`) is clearer.

## Checks

`scripts/chart-check.sh` runs `helm lint --strict`, renders every `ci/*-values.yaml`, checks
values that must be rejected, runs `scripts/chart-policy-check.py` (the security defaults above)
and validates all objects with kubeconform in strict mode against Kubernetes 1.35 schemas and the
cert-manager, Prometheus Operator, Gateway API and FastWAF CRD schemas; the console fixtures
(`ci/console-values.yaml`, `ci/console-trial-values.yaml`) cover both database modes, both event engines and
every console TLS mode. Tool paths and schema directories come
from `HELM`, `KUBECONFORM`, `PYTHON`, `K8S_VERSION`, `K8S_SCHEMA_DIR`, `CRD_SCHEMA_DIR` and
`WORK_DIR`; schemas are downloaded (pinned) when the directories are not given.
