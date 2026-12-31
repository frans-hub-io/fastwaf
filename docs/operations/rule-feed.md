# Rule feed (Enterprise)

`fastwaf feed sync` takes CVE rule packs and an IP reputation list from a signed feed at an HTTPS address or in an OCI
registry, and installs them as `FastWafRuleSet` objects. New rules count before they block. The chart runs it as a
CronJob. It needs the Enterprise image and a license that grants `feeds.virtualPatches` (packs) or
`feeds.ipReputation` (the list).

The rules are the same as in the Community rule packs ([how new CVE rules arrive](releases.md#how-new-cve-rules-arrive));
the feed changes how they reach the cluster. You can also build a feed of your own, see [below](#build-and-sign-a-feed).

## Turn it on

```yaml
cvePacks:
  source: external
feed:
  enabled: true
  source:
    url: https://rules.example.com/fastwaf/feed.json
  publicKey: |
    -----BEGIN PUBLIC KEY-----
    ...
    -----END PUBLIC KEY-----
networkPolicy:
  feedEgress:
    - to:
        - ipBlock:
            cidr: 203.0.113.20/32
      ports:
        - port: 443
          protocol: TCP
```

`cvePacks.source: external` makes the feed the only writer of the packs. The packs installed before stay in force; the
feed takes them over by name, and their rules that block today keep blocking.

| Value | Default | |
|---|---|---|
| `feed.schedule` | `17 * * * *` | when to check |
| `feed.source.url` | | address of `feed.json`; the signature is read from the same address with `.sig` |
| `feed.source.oci` | | instead of `url`: `registry/repository:tag` or `@sha256:...` of an artifact with the layers `feed.json` and `feed.json.sig` |
| `feed.source.existingSecret` | | Secret with `token`, or `username` and `password`, when `credentials` is on, and `ca.crt` when `customCa` is on |
| `feed.source.allowedCIDRs` | `[]` | private networks the source may be in; without an entry only public addresses are contacted |
| `feed.publicKey` | | the PEM public key (Ed25519 or ECDSA P-256) the feed must be signed with |
| `feed.stagingHours` | `24` | how long a new rule counts before it blocks, 0 to 2160 |
| `feed.virtualPatches.packs.<name>` | | `enabled: false` leaves a pack out, `stage: count` never lets it block, `version` pins it |
| `feed.ipReputation` | off | `enabled`, `action`, `version` as above; `except` lists networks that are never taken from the list |

## What is checked

A check changes something only when all of this holds; otherwise the installed rules stay in force and the Job fails with
the reason:

- the signature over the whole document verifies with `feed.publicKey`;
- the feed's `sequence` is not lower than the highest one accepted before, and the same number has the same content;
- the feed has not expired;
- a pack loads without a single diagnostic, is not older than the installed version, and does not carry other content
  under the installed version. A pack that fails is skipped, the others are installed.

The client writes rule sets only in the FastWAF namespace, and only those it installed itself or took over from the
controller. A rule set of yours with the same name is reported and left alone. It never deletes a rule set.

## Staging

A rule is known by its content. A new one is installed with `stage: count` and blocks once it was installed for
`stagingHours`. When a new version changes a rule that blocks today, the old rule keeps blocking and the new one counts
next to it as `<id>.next` until its time comes, so an update does not open a gap. The promotion happens at a check, so
the source must be reachable then.

For IP reputation every address has its own window: addresses that are already blocked stay blocked, new ones count
first, and addresses that left the list are released at the next check.

Look at what the new rules match before the window ends, in the [console](console.md) or in the audit log (`.next` ids
and rules with `stage: count`).

## Pin and go back

```yaml
feed:
  virtualPatches:
    packs:
      strapi:
        version: 2026.12.0
```

The pack stays at this version until you remove the pin. A feed carries earlier versions of each pack, so the same
setting goes back to one of them; rules that finished their window before block at once. A pinned version that has left
the feed stays installed. Run a check without waiting for the schedule:

```sh
kubectl -n fastwaf-system create job --from=cronjob/fastwaf-feed fastwaf-feed-now
```

## IP reputation

The list becomes the rule set `ip-reputation`, which applies like the CVE packs: to every policy, with the same opt-out
(`virtualPatchOverrides.disabledPacks`). It compares the client address FastWAF determined, so set the
[trusted proxies](../concepts/client-ip.md) first: behind an untrusted proxy every client has the proxy's address. A list holds
at most 50,000 addresses and networks; private ranges and networks larger than /12 (IPv4) or /24 (IPv6) are refused.

## State

The client keeps its state in ConfigMap `fastwaf-feed-state`: the accepted sequence, the installed versions, when each
rule was first installed, and the problems of the last check. The console shows it under **CVE packs & patches**. Alert on
failed Jobs of the CronJob `fastwaf-feed` to learn about a feed that stopped arriving.

## Build and sign a feed

`fastwaf-feed` is a tool of the Enterprise repository and is not in the image. It builds a feed from a directory of
packs, for example `rules/cve` of this repository or an unpacked
[rule pack release](releases.md):

```sh
fastwaf-feed keygen --name rules-2027 --out keys

fastwaf-feed build --first \
  --packs rules/cve \
  --ip-list reputation.txt --ip-version 2027.1.10 \
  --key keys/rules-2027.key --out feed-1

fastwaf-feed build --previous feed-1/feed.json \
  --packs rules/cve \
  --key keys/rules-2027.key --out feed-2
```

`--previous` continues the sequence and keeps the last versions of each pack (`--keep`, default 3). A changed pack needs a
new `metadata.version`; the command refuses other content under a published version. `--valid-days` (default 30) says how
long clients accept the feed, so publish a new one before that even when no rule changed. The IP list has one address or
network per line.

Check the result, then upload both files to a web server, or push them to a registry:

```sh
fastwaf feed verify feed-2/feed.json --key keys/rules-2027.pub

cd feed-2 && oras push registry.example.com/security/fastwaf-feed:stable feed.json feed.json.sig
```

Keep the private key offline. To change the key, publish a feed signed with the new one and set `feed.publicKey` in the
clusters; the sequence continues.

### Publish in the GitHub Container Registry

Log in with a token that has `write:packages`, push both files as one artifact, and move the tag the clusters follow:

```sh
echo "$GITHUB_TOKEN" | oras login ghcr.io --username example --password-stdin
cd feed-2
oras push ghcr.io/example/fastwaf-feed:42 feed.json feed.json.sig
oras tag ghcr.io/example/fastwaf-feed:42 stable
```

```yaml
feed:
  source:
    oci: ghcr.io/example/fastwaf-feed:stable
```

The document and its signature are layers of one artifact, so clients never see one without the other. Use the sequence of
the feed as the second tag to find earlier feeds. A new package is private: make it public in its settings, or give the
clusters a Secret with `username` and a `password` that has `read:packages`, and set `feed.source.credentials`.

The registry redirects downloads to another of its hosts, and the addresses of both change. `networkPolicy.feedEgress`
must allow HTTPS to them.

### The FransHub feed

FransHub publishes its feed as `ghcr.io/frans-hub-io/fastwaf-feed:stable` from the first release with the rule feed. The
workflow `feed.yml` of the public repository builds it from `rules/cve` every week and whenever a pack changes. Before it
signs, it runs the same checks of the packs as a release: attack samples, legitimate requests and the time budget. It checks
the signature with [`rules/feed.pub`](https://github.com/frans-hub-io/fastwaf/blob/main/rules/feed.pub). Put this public key
in `feed.publicKey`. The feed holds the CVE rule packs; add an IP reputation list with a feed of your own.

## The document

```json
{
  "format": 1,
  "kind": "FastWafFeed",
  "sequence": 42,
  "createdAt": "2027-01-10T08:00:00Z",
  "expiresAt": "2027-02-09T08:00:00Z",
  "packs": [
    {"apiVersion": "rules.fastwaf.franshub.io/v1", "kind": "VirtualPatchPack", "metadata": {"name": "strapi", "version": "2026.12.0", "product": "Strapi"}, "rules": []}
  ],
  "ipReputation": [
    {"version": "2027.1.10", "reviewBy": "2027-02-09", "entries": ["203.0.113.0/24"]}
  ]
}
```

Packs are the documents of the [CVE pack format](../concepts/cve-packs.md) as JSON. `feed.json.sig` is the base64 text
of an Ed25519 signature over the bytes of `feed.json`, or of an ECDSA P-256 signature as `cosign sign-blob` writes it.
