# Upgrades

## Chart and image

```sh
helm upgrade fastwaf oci://ghcr.io/frans-hub-io/charts/fastwaf --version 0.5.1 -n fastwaf-system --reset-then-reuse-values
```

From 0.4 or older, do the steps of [From 0.4 to 0.5](#from-04-to-05) first: the objects must be converted, and no controller
of 0.4 may run while you replace them.

- `--reset-then-reuse-values` (Helm 3.14 or later) keeps your values and takes the defaults of the new chart for the
  settings it adds. With `--reuse-values`
  the upgrade from 0.1 fails, because it also brings back settings that the chart no longer has.
- 0.2 refuses values that it does not know. Remove these from your own values first: `cvePacks.configMapName`,
  `console.access`, `console.approvals`, `console.writeNamespaces`, `console.siem`,
  `console.hub.clusters` and `console.networkPolicy.federationFrom`. `cvePacks.source: chart` becomes `builtin`. The
  [changelog](https://github.com/frans-hub-io/fastwaf/blob/main/CHANGELOG.md) names what replaces them.
- The data plane is updated Pod by Pod and keeps its capacity. The old controller stops before the new one starts, so two
  versions never write at the same time; for these seconds a change of an object waits, and requests are not affected.
  The controller and the data plane may differ by one minor version during an upgrade.
- Snapshot objects carry a format version; the data plane reads the current and the previous format, and the
  controller sends the highest format both sides support. Upgrade in any order within one minor.
- Run one installation per cluster: the controller name and the cluster-scoped RBAC objects are fixed.
- Glue objects carry `fastwaf.franshub.io/installation` (`controller.config.installationId`, default: the release
  namespace), and the controller deletes leftover glue only when the label carries its own id. Glue from a release
  without this label is re-labelled on the first reconcile; glue that is no longer wanted at that point keeps no label
  and stays. List it with
  `kubectl get <kind> -A -l 'app.kubernetes.io/managed-by=fastwaf,!fastwaf.franshub.io/installation'` and delete it.
- `file` spec sources: a policy reads only paths that start with its namespace (`<namespace>/...`) or a directory in
  `controller.config.sources.fileSourcesSharedDirs`. Mount each namespace's specs at `path: <namespace>` in
  `controller.specVolumes` and update `file.path` in the policies, or list the existing directory as shared.
- With `controller.config.watchNamespaces`, glue write rights are per namespace (`controller.config.glueNamespaces`,
  default: the watched namespaces). List every namespace that holds a Gateway targeted by your policies.
- Route-level policies raise a shared Gateway's buffer only up to `controller.config.maxTenantBodyBytes` (default
  4 MiB) or the Gateway policy's `overrides.bodyLimits.maxBodyBytes`; see [Gateways](../gateways/index.md).
- A route attached to several Gateways or listeners whose policies differ is bound to one policy that keeps the
  `overrides` of every parent, and is denied when the parents' `overrides` conflict (`AmbiguousRoute` on the
  route-level policy); see [Routes with several parents](../concepts/merging.md#routes-with-several-parents).
- The controller reads Namespaces (labels for listener `allowedRoutes` selectors; with `watchNamespaces` only those
  namespaces). The chart and `deploy/rbac/` grant it; installations with their own RBAC must add `get`, `list` and
  `watch` on `namespaces`, or the controller waits for the Namespace watch and does not reconcile.
- With `tls.gateway` in `helm` or `certManager` mode and a client CA, the data plane accepts only client certificates
  with the SAN `fastwaf-gateway-client`. If a gateway presents a certificate of your own, list its SAN in
  `tls.gateway.clientSans`.
- Use `image.tag` or `image.digest` pins in production; `latest` is rejected.

### To the release after 0.5.1

The [rule feed](rule-feed.md) is part of Community and on by default. After the upgrade a CronJob downloads signed CVE rule
packs from `ghcr.io` every six hours ([what leaves the cluster](rule-feed.md#what-leaves-the-cluster)). To keep the packs of the
image only, set `feed.enabled: false` in the same upgrade.

- With default values the packs of 0.5.1 stay in force until the new controller and the feed update them. Nothing needs to be
  done. A cluster without internet keeps the built-in packs; turn the feed off there, or use a [mirror](rule-feed.md#use-a-mirror).
- `cvePacks.source: external` without a feed: nothing changes, the feed stays off.
- A feed that is configured already (`feed.enabled: true` with `cvePacks.source: external`, a source and a key) works as before.
  `feed.source.url` is used when both it and `feed.source.oci` are set. Three things are new:
    - CVE packs need no license any more. IP reputation still does.
    - `feed.schedule` is empty by default, which means every six hours instead of every hour. Set it to keep your times.
    - A check that could not use the feed no longer fails its Job. Replace alerts on failed Jobs with the alert
      `FastWafRuleFeedStale`.
- `networkPolicy.feedEgress` may stay empty: port 443 on public addresses is open then. Your own rules replace that.
- With `--reuse-values` Helm keeps the defaults of 0.5.1, where the feed is off. Use `--reset-then-reuse-values`.
- Going back to 0.5.1: packs from the feed stay in force, and 0.5.1 does not change them. To get its built-in packs back, delete
  these objects: `kubectl -n fastwaf-system delete fastwafrulesets -l app.kubernetes.io/managed-by=fastwaf-feed`.

### From 0.4 to 0.5

The objects of FastWAF have a new format, `v1beta1`: one spelling for all values, durations as `10m` instead of numbers, and a
few fields in another place. Objects in `v1alpha1` can still be read, but no longer written. Convert them before the upgrade,
and replace them while the controller is stopped: the data plane and the gateway keep the last configuration meanwhile.

**No controller of 0.4 may run once you replace the first object.** It does not know the new names and would work without
the settings that carry them, for example without the allowed addresses of a listener. Step 4 stops it.

The rule sets that FastWAF installed itself (label `app.kubernetes.io/managed-by: fastwaf-controller` in the release
namespace) need no work: the new controller replaces them.

If you approve changes in the Enterprise console, apply or reject the open ones first: a proposal keeps the format it was
written in.

1. Export the objects and convert them. Add the `fastwaf*` objects of FastWAF's own gateway and of the console if you use
   them. If your manifests are in Git, convert those.

    ```sh
    kubectl get fastwafpolicies,fastwafapispecs,fastwafrulesets,fastwafinstallations -A -o yaml > old.yaml
    fastwaf migrate v1beta1 --file old.yaml --out new.yaml
    ```

2. Read the report and correct what it names; see [fastwaf migrate v1beta1](../reference/cli.md#fastwaf-migrate-v1beta1). Try
   the result with `fastwaf compile` of the new version: it accepts the same files as the controller.
3. Adapt your Helm values: `cvePacks.packs.<pack>.stage` and `feed.*.stage` are now `action` with `Block` or `Log`.
4. Stop the controller, wait until its Pods are gone, install the new CustomResourceDefinitions from `deploy/crds/` of the
   release, and replace the objects. Do not delete the definitions or the objects: that would also remove the filters of your gateway.

    ```sh
    kubectl -n fastwaf-system scale deployment/fastwaf-controller --replicas=0
    kubectl -n fastwaf-system wait --for=delete pod -l app.kubernetes.io/component=controller --timeout=60s
    kubectl apply --server-side --force-conflicts -f deploy/crds/
    kubectl replace -f new.yaml
    ```

5. Upgrade the chart. It starts the new controller.
6. Check that every policy has `Programmed=True`. With a GitOps tool, pause it from step 4 until the converted manifests are
   merged.

As long as one object is still in the old format, or has a value that the new format does not allow, the new controller
changes nothing: the data plane and the gateway keep the last configuration. Its Pods run but do not become Ready, and
`helm upgrade --wait` does not finish. The reason names the objects and the fields; it is in the log of the controller, in
`/readyz` and in an Event:

```sh
kubectl -n fastwaf-system get events --field-selector reason=WaitingForConversion
```

If you upgraded the chart without these steps, the objects still hold all their settings: the chart stops the controller of 0.4
before the new one starts.

**Do not change an object that is not converted in any other way than replacing it with the converted manifest.** An edit, a
patch, a label or an annotation makes Kubernetes store the object in the new format without the settings whose names changed, and
the controller then takes it as converted. Pause tools that write to these objects, and export them (step 1) before anything
else.

Check with `kubectl -n fastwaf-system get pods` that no Pod of 0.4 is left, convert the objects that are named and
replace them. The new controller goes on by itself within seconds. Do not wait long: new Pods of the data plane become Ready
only when the controller works.

### From 0.2 to 0.3

- The HTTP requests of one client may hold at most 25 % of the memory budget of a proxy of FastWAF's own gateway. When a
  load balancer or CDN stands in front, set `http.clientAddress` in a
  [listener policy](../gateway/reference/listenerpolicy.md) so that its clients are told apart, or
  `gateway.proxy.limits.maxMemoryPercentPerSource: 100` for the behaviour of 0.2.
- Port 9091 is reserved in the proxies of FastWAF's own gateway. Move a listener that uses it to another port.
- The chart creates the Secret `fastwaf-challenge` with the key for browser challenges. With tools that render the chart
  without access to the cluster, set `challenge.existingSecret`, see [Bot protection](../guides/bot-protection.md).

## CRD

The CRD is rendered by the chart from `files/crds/` when `crds.install: true`, so `helm upgrade` updates it.
`crds.keep: true` (default) keeps CRD and policies on uninstall. If you manage CRDs yourself (`crds.install: false`),
apply `deploy/crds/fastwafpolicies.yaml` with `kubectl apply --server-side` before upgrading the chart; the definition is
too large for a client-side apply. The API is `v1beta1`: fields may be added in a minor version, and a change that needs
new manifests comes with a new API version and a converter.

## Internal certificates

| Mode | Renewal |
|---|---|
| cert-manager | automatic; both sides re-read certificate files every 60 seconds |
| `helm` | reissued by the first `helm upgrade` within `renewBeforeDays` (default 180) of expiry; plan an upgrade at least once a year |
| `existingSecrets` | you rotate them |

When the CA changes, both sides pick it up within about two minutes; snapshot delivery pauses for that window while
data planes keep serving the last snapshot. Each side trusts the CA in the other side's Secret (`ca.crt`): the
controller certificate has its own CA (`fastwaf-controller-ca` with cert-manager, a per-certificate CA in `helm`
mode). Upgrading from a chart that used one CA for both certificates reissues them once in `helm` mode and reissues
the controller certificate with cert-manager; data-plane pods close their snapshot streams when the controller CA
changes and the controller reconnects.

`helm template` and GitOps tools that render without cluster access cannot read existing Secrets, so `helm` mode would
issue new certificates on every render; use cert-manager or `existingSecrets` there.

## Gateway upgrades

Upgrade the gateway and FastWAF separately and check [Gateways](../gateways/index.md) for tested versions. After a
gateway upgrade verify that the generated glue is still accepted (`Programmed=True`). Istio's `EnvoyFilter` is the
most version-sensitive.

## Roll back

`helm rollback fastwaf`. The data plane keeps its last snapshot while pods restart. Policies are not changed by a rollback.

There is no rollback from 0.5 to 0.4: the objects are stored in the new format, and a controller of 0.4 would work without
the settings it does not know. Correct the objects instead; the data plane keeps the last configuration meanwhile.

## Configuration in ConfigMaps

Versions up to 0.1.4 kept OpenAPI documents, rule sets, CVE rule packs, CA certificates and signing keys in ConfigMaps. They
are now [objects of their own](../reference/configuration-objects.md) or fields of the policy, and the ConfigMap references
are gone from the CRD. Before the upgrade, convert the manifests and keep the result ready:

```sh
fastwaf migrate config-maps --file policies.yaml --file configmaps.yaml --out objects.yaml
```

The files can be manifests from your repository or the output of `kubectl get -o yaml`. After the upgrade apply `objects.yaml`. The data plane keeps its last snapshot until then. The chart no longer renders
`fastwaf-cve-packs`: the controller installs the packs itself, `cvePacks.configMapName` is gone, and `cvePacks.source: chart`
is now `builtin`.

## Before you upgrade

1. Put new policies and mode changes in `Monitor` first; do not combine them with an upgrade.
2. Check `fastwaf_controller_dataplanes{state="in_sync"}` equals the number of data-plane pods before and after.
3. Watch `fastwaf_snapshot_apply_total{result="error"}` and the alerts below.
