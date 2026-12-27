# Remote specification sources (Enterprise)

The Enterprise edition reads OpenAPI and Swagger documents from an HTTPS URL, a Git repository or an OCI registry, in
addition to the Community sources (`FastWafApiSpec`, inline, file). The controller refreshes them on an interval, can pin them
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
        caCertificates: |                       # optional private CA, PEM
          -----BEGIN CERTIFICATE-----
          ...
          -----END CERTIFICATE-----
      refreshInterval: 10m
      sha256: 4b5a8f6b2e0c4d0a6f1e2d3c4b5a69788776655443322110ffeeddccbbaa9988   # optional pin
```

A server that needs credentials gets `secretRef: {name: spec-portal}` instead of `caCertificates` (see
[Credentials](#credentials)).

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
`sources.remote.maxGitPackBytes` (64 MiB), and the unpacked objects of the commit together by the larger of
`maxGitPackBytes` and four times `sources.maxSpecBytes`; a pack holds at most 100,000 objects. Keep specifications in a
small repository of their own. Repositories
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
  `sources.remote.minRefreshSeconds` (30 s) or longer than `24h`. The controller reconciles when a source is due, not
  only on its periodic resync.
- Fetches run in the background: at most 8 at once, and at most 2 at once for the policies of one namespace, so slow
  origins of one namespace do not delay policy changes of the others. A reconcile waits at most 2 seconds for the fetches
  it started (30 seconds right after the controller starts); a fetch that takes longer applies as soon as it completes.
  Until the first fetch of a new source completes, the policy reports `fastwaf.franshub.io/ResolvedRefs=False`
  (`SourceFetchFailed`, "first fetch in progress") and its previous generation, if any, keeps serving.
- The policies of one namespace may use at most 64 distinct remote sources. The controller keeps at most 64 MiB of
  remote documents per namespace (at least one document of `sources.maxSpecBytes`) and 256 MiB in total; a document
  over these limits counts as a failed fetch. The cached document of a source that no policy uses any more is dropped
  at the next reconcile.
- A failed fetch never drops protection. The last good document keeps serving, `status.openapi[].lastError` shows the
  error and the policy gets the warning `policy.sourceStale`. Retries back off from 10 seconds up to 10 minutes, never
  longer than the refresh interval. A source that never fetched successfully reports
  `fastwaf.franshub.io/ResolvedRefs=False`, reason `SourceFetchFailed`, `RefNotFound`, `RefNotPermitted` or `SpecInvalid`.
- When a reference becomes forbidden (`RefNotPermitted`: the Secret no longer allows the namespace or the host, the
  Secret was removed from `credentialSecrets` or deleted, the address is refused), the cached copy is dropped instead of kept. The
  controller re-checks these references on every reconcile, not only when the source is fetched again (a credential
  Secret's annotations are read again at most every 15 seconds).
- Connection errors appear in `status.openapi[].lastError` as one message ("connection failed"), whatever the cause, so
  that policy authors cannot probe which names resolve or which ports answer inside the cluster. The controller log
  has the cause.
- After a controller restart, while a source cannot be fetched, the policy keeps serving with the last good document. The
  controller stores the documents of served policies, compressed, in ConfigMaps of its own namespace; only the FastWAF
  operators need access to them.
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
        publicKey: |                                           # PEM public key, ECDSA P-256 or Ed25519
          -----BEGIN PUBLIC KEY-----
          ...
          -----END PUBLIC KEY-----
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

The public key is part of the policy. When the key changes, an unchanged document (`304`, the same commit or manifest digest) is not
kept: it is downloaded and verified again with the new key.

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
    fastwaf.franshub.io/source-hosts: "registry.example.com"  # required: where the credentials may be sent
stringData:
  username: reader
  password: <access token>
  # or: token: <bearer token>
```

- A Secret must be listed in the controller configuration (`sources.remote.credentialSecrets`); the chart grants the
  controller `get` on exactly these names and on no other Secret.
- A policy may use it only when its namespace is named in `fastwaf.franshub.io/source-namespaces`.
- `fastwaf.franshub.io/source-hosts` is required: a Secret without it is not used, and the policy reports
  `RefNotPermitted`. It lists where the credentials may be sent, comma-separated: `host` (HTTPS on port 443),
  `host:port` (HTTPS on that port), or `http://host[:port]` / `https://host[:port]`. Scheme, host and port must all
  match the source URL (for OCI, the registry). Credentials are sent only to listed places: redirects to another host
  and OCI token endpoints (`realm`) on a host that is not listed get no credentials.
- URL sources send `token` as `Authorization: Bearer` and `username`/`password` as Basic. Git uses Basic (an access
  token as the password). OCI uses them for the registry token endpoint, or `token` directly as a bearer token.
- Documents fetched for one namespace are never served to policies of another namespace from the cache.
- Credentials in the URL itself are refused.
- A connection that carries a Secret's credentials trusts only a CA bundle of the operator: key `ca.crt` of the same
  Secret. `caCertificates` cannot be combined with `secretRef`; the API server refuses such a policy.

## Network rules

| Rule | Default |
|---|---|
| Schemes | `https` only; `http` URLs and `oci.plainHttp` need `sources.remote.allowHttp: true` |
| Addresses | the controller refuses private, loopback, link-local, shared, multicast, documentation and reserved addresses (IPv4 and IPv6, also IPv4-mapped), both for IP literals and after DNS resolution. List the ranges of internal servers in `sources.remote.allowedCIDRs` |
| Redirects | at most 5, only to the same scheme and to permitted addresses; credentials are not sent to another host |
| Proxies | not used (`HTTPS_PROXY` is ignored) |
| Timeouts | connect `sources.remote.connectTimeoutSeconds` (10), whole fetch `sources.remote.timeoutSeconds` (60) |
| Sizes | document `sources.maxSpecBytes` (8 MiB), Git pack `sources.remote.maxGitPackBytes`, manifests and signatures 4 MiB and 16 KiB |
| TLS | public roots, or only the CA bundle of `caCertificates` (or of key `ca.crt` of the credential Secret) when it is set; see Credentials |

`sources.remote.allowedCIDRs` applies to every namespace whose policies may use remote sources: a range opened for one
team's Git server can be reached by the sources of every such namespace. Open only the addresses of the servers that
hold specifications, not whole internal networks.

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

In the Community edition the controller reads key sets (`callerIdentity.jwt.issuers[].jwks.url`) with `allowedCIDRs`,
`allowHttp` and the times above. A policy with a remote specification source reports `LicenseRequired`.

## Licensing and expiry

Remote sources follow the [freeze rule](../editions.md#what-happens-on-expiry): after a license expires, accepted
sources keep applying and keep refreshing, while new or changed remote sources are rejected with `LicenseRequired`
until the license is renewed.
