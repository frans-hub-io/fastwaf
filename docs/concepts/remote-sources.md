# Remote specification sources (Enterprise)

The Enterprise edition reads OpenAPI and Swagger documents from an HTTPS URL, a Git repository or an OCI registry, in
addition to the Community sources (ConfigMap, inline, file). The controller refreshes them on an interval, can pin them
to a digest or commit, and can require a signature. The feature id in the license is `openapi.remoteSources`.

Only the controller fetches. The data plane receives the imported model inside the snapshot, as with every other
source, and keeps needing no egress.

## Sources

### URL

```yaml
openapi:
  sources:
    - name: orders
      url:
        url: https://specs.example.com/orders/openapi.yaml
        secretRef: {name: spec-portal}          # optional, see Credentials
        caConfigMapRef: {name: spec-ca, key: ca.crt}   # optional private CA
      refreshInterval: 10m
      sha256: 4b5a8f6b2e0c4d0a6f1e2d3c4b5a69788776655443322110ffeeddccbbaa9988   # optional pin
```

The controller sends `If-None-Match` with the last `ETag`; a `304 Not Modified` keeps the document without
downloading it again.

### Git

```yaml
    - name: orders
      git:
        url: https://git.example.com/team/specs.git
        ref: main            # branch, tag or full ref; default the remote HEAD
        commit: 1f0c2e...    # optional 40-digit pin
        path: orders/openapi.yaml
        secretRef: {name: spec-git}
      refreshInterval: 5m
```

Git is read over smart HTTP (protocol version 2), the protocol every common Git server speaks over HTTPS. The
controller lists the ref, fetches only that one commit with depth 1, and reads the file from the commit's tree in
memory: no `git` binary, no working tree, no history. Every object below the commit is checked against its SHA-1 id.

- `ref` alone follows the branch or tag.
- `commit` alone fetches exactly that commit. The server must allow fetching a commit by id; hosted services differ,
  and `git http-backend` needs `uploadpack.allowReachableSHA1InWant` or `uploadpack.allowAnySHA1InWant`. Where it is
  not allowed, pin with `ref` and `commit` together.
- `ref` and `commit` together follow the ref but fail while it points at another commit.
- Annotated tags are followed to their commit. Symbolic links and submodules are not followed.

When the ref still points at the commit already loaded, the pack is not downloaded again. The pack size is capped by
`sources.remote.maxGitPackBytes` (64 MiB): keep specifications in a repository whose files fit in it. Repositories
in SHA-256 object format are not supported.

### OCI

```yaml
    - name: orders
      oci:
        reference: registry.example.com/team/orders-spec:1.4
        digest: sha256:7d1c...   # optional pin; the manifest is then fetched by digest
        file: openapi.yaml       # layer title; may be omitted when the artifact has one layer
        secretRef: {name: spec-registry}
      refreshInterval: 15m
```

The document is a layer of an OCI artifact, for example pushed with
`oras push registry.example.com/team/orders-spec:1.4 openapi.yaml:application/yaml`. The controller resolves the tag,
checks the manifest digest against the pin, picks the layer whose `org.opencontainers.image.title` annotation equals
`file`, and checks the layer against its sha256 digest. Image indexes are refused: reference a single manifest. The
registry bearer-token flow is supported. When the tag still resolves to the manifest already loaded, the layer is not
downloaded again.

## Refresh, failures and status

- `refreshInterval` (default `5m`) is how often a source is fetched, plus up to 10 % jitter. It cannot be shorter than
  `sources.remote.minRefreshSeconds` (30 s). The controller reconciles when a source is due, not only on its periodic
  resync.
- A failed fetch never drops protection. The last good document keeps serving, `status.openapi[].lastError` shows the
  error and the policy gets the warning `policy.sourceStale`. Retries back off from 10 seconds up to 10 minutes, never
  longer than the refresh interval. A source that never fetched successfully reports
  `fastwaf.franshub.io/ResolvedRefs=False`, reason `SourceFetchFailed`, `RefNotFound`, `RefNotPermitted` or `SpecInvalid`.
- When a reference becomes forbidden (`RefNotPermitted`: the Secret no longer allows the namespace, the ReferenceGrant
  was removed, the address is refused), the cached copy is dropped instead of kept.
- After a controller restart, while a source cannot be fetched, the controller serves the model it recovers from the
  data-plane pods when one of them still holds it (the same recovery as for frozen Enterprise settings).
- A signature that does not verify, a pin that does not match or a document over the size limit counts as a failed
  fetch: the last verified document keeps serving.

`status.openapi[]` reports per source:

| Field | Meaning |
|---|---|
| `digest` | sha256 of the document in force |
| `revision` | commit (Git), manifest digest (OCI) or `ETag` (URL) |
| `fetchedAt` | last successful fetch or revalidation |
| `nextRefreshAt` | when the next fetch is due |
| `verifiedBy` | the key that verified the signature (`ecdsa-p256 sha256:<key digest>`) |
| `lastError` | the last error while the last good document keeps serving |

Metrics: `fastwaf_controller_source_fetch_total{kind, result}` (`kind` `url`, `git`, `oci`; `result` `ok`,
`unchanged`, `error`) and `fastwaf_controller_source_fetch_duration_seconds{kind}`.

## Signatures

```yaml
      signature:
        publicKeyRef: {name: spec-signing, key: cosign.pub}   # PEM public key, ECDSA P-256 or Ed25519
        url: https://specs.example.com/orders/openapi.yaml.sig   # URL sources; default <url>.sig
        path: orders/openapi.yaml.sig                            # Git sources; default <path>.sig
```

Verification is offline: no transparency log and no certificate authority are contacted, so it works in
air-gapped clusters.

- **URL and Git**: a detached signature over the document bytes, as raw bytes or base64. ECDSA P-256 with SHA-256
  (`cosign sign-blob --key cosign.key --tlog-upload=false openapi.yaml > openapi.yaml.sig`, or
  `openssl dgst -sha256 -sign key.pem -out openapi.yaml.sig openapi.yaml`) or Ed25519. For Git, the signature file
  is read from the same commit.
- **OCI**: a cosign key-pair signature stored in the registry under the tag `sha256-<manifest digest>.sig` (the
  format `cosign sign --key cosign.key --tlog-upload=false <reference>@<digest>` writes with cosign 2). The signed
  payload must name the manifest digest. The newer Sigstore bundle format and keyless signatures are not supported
  yet.

The public key lives in a ConfigMap in the policy namespace (another namespace needs a ReferenceGrant, as for
ConfigMap sources).

## Credentials

Credentials are Secrets in the controller namespace, under the control of the cluster operator:

```yaml
apiVersion: v1
kind: Secret
metadata:
  name: spec-registry
  namespace: fastwaf-system
  annotations:
    fastwaf.franshub.io/source-namespaces: "shop, payments"   # required; "*" for every namespace
    fastwaf.franshub.io/source-hosts: "registry.example.com"  # optional: hosts the credentials may go to
stringData:
  username: reader
  password: <access token>
  # or: token: <bearer token>
```

- A Secret must be listed in the controller configuration (`sources.remote.credentialSecrets`); the chart grants the
  controller `get` on exactly these names and on no other Secret.
- A policy may use it only when its namespace is named in `fastwaf.franshub.io/source-namespaces`. Without
  `fastwaf.franshub.io/source-hosts`, a policy author in an allowed namespace can make the controller send the
  credentials to any host the policy names, so set the annotation for anything sensitive.
- URL sources send `token` as `Authorization: Bearer` and `username`/`password` as Basic. Git uses Basic (an access
  token as the password). OCI uses them for the registry token endpoint, or `token` directly as a bearer token.
- Documents fetched for one namespace are never served to policies of another namespace from the cache.
- Credentials in the URL itself are refused.

## Network rules

| Rule | Default |
|---|---|
| Schemes | `https` only; `http` URLs and `oci.plainHttp` need `sources.remote.allowHttp: true` |
| Addresses | the controller refuses private, loopback, link-local, shared, multicast, documentation and reserved addresses (IPv4 and IPv6, also IPv4-mapped), both for IP literals and after DNS resolution. List the ranges of internal servers in `sources.remote.allowedCIDRs` |
| Redirects | at most 5, only to the same scheme and to permitted addresses; credentials are not sent to another host |
| Proxies | not used (`HTTPS_PROXY` is ignored) |
| Timeouts | connect `sources.remote.connectTimeoutSeconds` (10), whole fetch `sources.remote.timeoutSeconds` (60) |
| Sizes | document `sources.maxSpecBytes` (8 MiB), Git pack `sources.remote.maxGitPackBytes`, manifests and signatures 4 MiB and 16 KiB |
| TLS | public roots, or only the CA bundle of `caConfigMapRef` when it is set |

With the chart's NetworkPolicy on, allow the controller to reach the hosts in `networkPolicy.controllerExtraEgress`.

## Controller configuration

```yaml
controller:
  config:
    sources:
      remote:
        credentialSecrets: [spec-registry, spec-git]
        allowedCIDRs: ["198.51.100.0/24"]   # internal Git server or registry
        allowHttp: false
        connectTimeoutSeconds: 10
        timeoutSeconds: 60
        defaultRefreshSeconds: 300
        minRefreshSeconds: 30
        maxGitPackBytes: 67108864
```

The Community edition accepts and ignores these keys; a policy with a remote source reports `LicenseRequired`.

## Licensing and expiry

Remote sources follow the [freeze rule](../editions.md#what-happens-on-expiry): after a license expires, accepted
sources keep applying and keep refreshing, while new or changed remote sources are rejected with `LicenseRequired`
until the license is renewed.
