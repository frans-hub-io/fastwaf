# Uninstall

## Remove policies first (recommended)

Deleting a `FastWafPolicy` makes the controller remove the gateway objects it generated for it (they carry the
label `app.kubernetes.io/managed-by: fastwaf`). Remove the policies while the controller is still running:

```sh
kubectl delete fastwafpolicies --all --all-namespaces
kubectl get envoyextensionpolicies,clienttrafficpolicies,backendtrafficpolicies -A -l app.kubernetes.io/managed-by=fastwaf
```

The controller removes the glue within a few seconds; repeat the second command until it prints `No resources found`.
Adapt it to your gateway (`gatewayextensions`, `trafficpolicies`, `listenerpolicies`,
`envoyfilters`, `middlewares`). In Traefik `patch` mode, also remove the `ExtensionRef` filters the controller
added to your routes.

If you delete the controller first, the gateway keeps calling the data plane. Remove or scale down the data plane
only after the glue is gone, otherwise a closed failure mode makes the gateway answer with an error for every request.

## Remove FastWAF

```sh
helm uninstall fastwaf -n fastwaf-system
```

By default (`crds.keep: true`) the CRDs carry `helm.sh/resource-policy: keep`, so the CRDs and any remaining
objects stay. To delete them too:

```sh
kubectl delete crd fastwafpolicies.fastwaf.franshub.io fastwafapispecs.fastwaf.franshub.io \
  fastwafrulesets.fastwaf.franshub.io fastwafinstallations.fastwaf.franshub.io
```

The controller writes a few objects at run time that Helm does not own, so they stay after `helm uninstall`:

| Object | In namespace `fastwaf-system` |
|---|---|
| ConfigMap `fastwaf-controller-state` | the controller's persisted state |
| ConfigMaps `fastwaf-last-good-<n>` | the last good policies and their documents |
| FastWafRuleSets labelled `app.kubernetes.io/managed-by: fastwaf-controller` | the installed CVE rule packs |
| ConfigMap `fastwaf-entitlements` | the edition and license state the controller publishes (also in Community) |
| ConfigMap `fastwaf-license-state` | Enterprise edition only |
| Lease `fastwaf-controller` | leader election |
| ReferenceGrants `fastwaf-glue`, `fastwaf-glue-2`, ... | only when a gateway needed them for glue in another namespace |

Delete the namespace to remove them all, or delete them one by one if you keep the namespace:

```sh
kubectl delete namespace fastwaf-system
```
