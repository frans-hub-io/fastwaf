# Upgrades

## Chart and image

```sh
helm upgrade fastwaf deploy/helm/fastwaf -n fastwaf-system --reuse-values
```

- Rolling updates keep capacity. The controller and the data plane may differ by one minor version during an upgrade.
- Snapshot objects carry a format version; the data plane reads the current and the previous format, and the
  controller sends the highest format both sides support. Upgrade in any order within one minor.
- Run one installation per cluster: the controller name and the cluster-scoped RBAC objects are fixed.
- Use `image.tag` or `image.digest` pins in production; `latest` is rejected.

## CRD

The CRD is rendered by the chart from `files/crds/` when `crds.install: true`, so `helm upgrade` updates it.
`crds.keep: true` (default) keeps CRD and policies on uninstall. If you manage CRDs yourself (`crds.install: false`),
apply `deploy/crds/fastwafpolicies.yaml` before upgrading the chart. The API is `v1alpha1`; read the release notes for
changes before upgrading across minors.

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

## Before you upgrade

1. Put new policies and mode changes in `monitor` first; do not combine them with an upgrade.
2. Check `fastwaf_controller_dataplanes{state="in_sync"}` equals the number of data-plane pods before and after.
3. Watch `fastwaf_snapshot_apply_total{result="error"}` and the alerts below.
