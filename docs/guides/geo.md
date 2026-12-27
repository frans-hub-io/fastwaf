# Country and network rules

A policy can act on the country and on the network (autonomous system) of the client.

```yaml
apiVersion: fastwaf.franshub.io/v1alpha1
kind: FastWafPolicy
metadata: {name: orders, namespace: shop}
spec:
  targetRefs:
    - {group: gateway.networking.k8s.io, kind: HTTPRoute, name: orders}
  defaults:
    geo:
      rules:
        - {name: only-our-markets, notCountries: [UA, PL, ZZ], action: Block}
        - {name: hosting, asns: [64496, 64500], action: Score, score: 3}
```

## Databases

FastWAF ships no address database. Bring one in the MMDB format, for example from MaxMind, DB-IP, IPinfo or IPLocate, and
check its licence. FastWAF reads the country from `country.iso_code`, `country_code` or `country`, and the network from
`autonomous_system_number` or `asn`.

Mount it with the Helm values. `geo.volume` takes any volume source of a pod:

```yaml
geo:
  countryDatabase: country.mmdb
  networkDatabase: asn.mmdb
  volume:
    image:
      reference: registry.example.com/platform/address-databases:2026-12
```

- **An image** with only the files works where the cluster supports
  [image volumes](https://kubernetes.io/docs/concepts/storage/volumes/#image). A new tag rolls the pods.
- **A `persistentVolumeClaim`** suits a job that downloads new files. Every data-plane and gateway proxy pod mounts it, so
  it needs `ReadWriteMany` or `ReadOnlyMany`. Write a new file next to the old one and rename it. The pods check for a
  change every `geo.reloadSeconds` (60) and load it without a restart.

Both values may name the same file. Each pod holds the databases in memory; add their size to its memory limit.

A file that is missing or does not load is logged, and the pod serves on without it or with the version it has.
`fastwaf_geo_database_build_timestamp_seconds` is the build time of what is loaded, and 0 without a database.

## Rules

A rule matches when all its conditions do. Every rule that matches acts.

| Field | Matches |
|---|---|
| `countries` | clients in one of these countries (two-letter ISO 3166-1 codes in upper case) |
| `notCountries` | clients in none of these countries |
| `asns` | clients in one of these autonomous systems |
| `notAsns` | clients in none of these autonomous systems |

`action` is `Log`, `Tag`, `Score` or `Block`, as for [IP reputation](ip-reputation.md#actions).

**Unknown addresses.** Private addresses, addresses missing from the database and every address without a database have the
country `ZZ` and the network `0`. The rule `only-our-markets` above lets them pass because it lists `ZZ`; without `ZZ` it
refuses them, and all clients while no database is loaded. A policy that needs a database the chart does not mount gets a
warning in its status.

The check uses the client address that FastWAF resolved; see [Client IP](../concepts/client-ip.md) before you use `Block`
behind a load balancer. A country says where an address is registered or used, not where a person is: VPNs, mobile
networks and proxies are placed elsewhere.

The [audit log](../reference/audit-log.md) has the country and network of every client as `request.clientCountry` and
`request.clientAsn`, and [`fastwaf watch`](../operations/watch.md) shows them, also without a rule.

## Before the first request

On [FastWAF's own gateway](../gateway/index.md) the same conditions work for whole connections, also for TCP, TLS, MQTT and
UDP, with `limits.sourceRules` of a
[FastWafListenerPolicy](../gateway/reference/listenerpolicy.md#rules-on-the-country-and-network).
