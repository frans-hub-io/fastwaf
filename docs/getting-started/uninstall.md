# Uninstall

## Remove policies first (recommended)

Deleting a `FastWafPolicy` makes the controller remove the gateway objects it generated for it (they carry the
label `app.kubernetes.io/managed-by: fastwaf`). Remove the policies while the controller is still running:

```sh
kubectl delete fastwafpolicies --all --all-namespaces
kubectl get envoyextensionpolicies,clienttrafficpolicies -A -l app.kubernetes.io/managed-by=fastwaf
```

Adapt the second command to your gateway (`gatewayextensions`, `trafficpolicies`, `listenerpolicies`,
`envoyfilters`, `middlewares`). In Traefik `patch` mode, also remove the `ExtensionRef` filters the controller
added to your routes.

If you delete the controller first, the gateway keeps calling the data plane. Remove or scale down the data plane
only after the glue is gone, otherwise a closed failure mode makes the gateway answer with an error for every request.

## Remove FastWAF

```sh
helm uninstall fastwaf -n fastwaf-system
```

By default (`crds.keep: true`) the CRD carries `helm.sh/resource-policy: keep`, so the CRD and any remaining
policies stay. To delete them too:

```sh
kubectl delete crd fastwafpolicies.fastwaf.franshub.io
```

Leftovers you may want to delete: the `ReferenceGrant` objects named `fastwaf-glue` (and `fastwaf-glue-2`, ...)
that the controller wrote in the FastWAF namespace, the namespace `fastwaf-system`, and the ConfigMap
`fastwaf-controller-state` if the namespace is kept.
