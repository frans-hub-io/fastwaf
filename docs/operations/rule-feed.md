# Rule feed

FastWAF takes new CVE rule packs from a signed feed by itself. A CronJob runs `fastwaf feed sync` every six hours, checks the
signature and installs the packs as `FastWafRuleSet` objects. A new rule counts for 24 hours before it blocks. This is part of
Community and on by default. The rules are the ones of the
[rule pack releases](releases.md#how-new-cve-rules-arrive); the feed only changes how they reach the cluster.

The same client installs an [IP reputation](#ip-reputation) list. That part is Enterprise and needs a license with
`feeds.ipReputation`.

The packs that are built into the image are installed at once and need no connection. When the feed cannot be reached, now or
ever, the installed rules stay in force.

## What leaves the cluster

Every check downloads one artifact from `ghcr.io/frans-hub-io/fastwaf-feed:stable`. The requests are `GET` over HTTPS:

- an anonymous read token from the registry, for the name of the repository;
- the manifest under the tag `stable`;
- its two files, `feed.json` and `feed.json.sig`. The registry redirects these to its storage host.

The requests carry the headers `Host`, `Accept`, `User-Agent: fastwaf` and the anonymous token. They carry no version, no
name or id of the cluster, no license, no policies and no data about traffic. As with every download, the registry sees the
public address that the request comes from and the time. FransHub does not run the registry. Nothing is sent back about what was
installed.

The time of the checks is made from the release name and the namespace, so that installations do not all ask in the same
minute. With your own [mirror](#use-a-mirror) nothing goes to the internet.

## Turn it off

```yaml
feed:
  enabled: false
```

This removes the CronJob, its rights and its network rule. Packs that came from the feed stay in force. The controller takes
each of them back once the image has the same or a newer version.

Until then a pack stays as it is. Rules that block keep blocking, and rules that still [count](#staging) keep counting: only
the client ends the counting period. The same holds for one pack that you exclude with
`feed.virtualPatches.packs.<name>.enabled: false`. The controller logs each such rule set once, as `the rule feed does not
update this rule set any more`. To see which rules count:

```sh
kubectl -n fastwaf-system get fastwafrulesets -l app.kubernetes.io/managed-by=fastwaf-feed \
  -o jsonpath='{range .items[*]}{.metadata.name}{": "}{.spec.rules[?(@.stage=="count")].id}{"\n"}{end}'
```

There are three ways on:

- Wait with turning it off until `counting` is 0 for every pack in the [state](#state).
- Go back to the pack of the image: `kubectl -n fastwaf-system delete fastwafruleset <name>`. The controller installs its
  built-in version again, and that one blocks at once. A pack the image does not have is gone after that, and so is every pack
  with `cvePacks.install: false` or `cvePacks.source: external`.
- Let a rule block: `kubectl -n fastwaf-system edit fastwafruleset <name>` and remove its `stage: count`. For a rule
  `<id>.next`, also delete the rule `<id>` and take `.next` off the id. Some rules count because the pack wants it; their
  description says why.

When you turn the feed on again, rules that still count start a new period.

`feed.enabled: auto` (the default) is on while the chart installs the built-in packs. With `cvePacks.install: false` or
`cvePacks.source: external` it is off, and `feed.enabled: true` turns it on there.

## Values

| Value | Default | |
|---|---|---|
| `feed.enabled` | `auto` | `true`, `false`, or `auto` as above |
| `feed.schedule` | | when to check, as a cron expression; empty: every six hours at a time made from the release name and namespace |
| `feed.source.oci` | `ghcr.io/frans-hub-io/fastwaf-feed:stable` | `registry/repository:tag` or `@sha256:...` of an artifact with the layers `feed.json` and `feed.json.sig` |
| `feed.source.url` | | used instead of `oci` when set: address of `feed.json`; the signature is read from the same address with `.sig` |
| `feed.source.existingSecret` | | Secret with `token`, or `username` and `password`, when `credentials` is on, and `ca.crt` when `customCa` is on |
| `feed.source.allowedCIDRs` | `[]` | private networks the source may be in; without an entry only public addresses are contacted |
| `feed.publicKey` | | PEM public key (Ed25519 or ECDSA P-256) the feed must be signed with; empty: the key of the FransHub feed |
| `feed.stagingHours` | `24` | how long a new rule counts before it blocks, 0 to 2160 |
| `feed.virtualPatches.enabled` | `true` | take CVE rule packs from the feed |
| `feed.virtualPatches.packs.<name>` | | `enabled: false` leaves a pack to the controller, `action: Log` never lets it block, `version` pins it |
| `feed.ipReputation` | off | Enterprise: `enabled`, `action`, `version` as above; `except` lists networks that are never taken from the list |

The settings in `cvePacks.packs` count for the feed too: a pack with `enabled: false` is not installed, and `action: Log` stays.

## Which version of a pack is installed

Two writers install packs: the controller, from its image, and the client of the feed. Each pack has one of them at a time. The
label `app.kubernetes.io/managed-by` names it: `fastwaf-controller` or `fastwaf-feed`.

- **New installation:** the controller installs the built-in packs at once, and the client waits for them.
- **The feed has the same or a newer version:** the client takes the pack over at the next check, and the controller leaves it
  alone from then on. Rules that block keep blocking.
- **An upgrade of FastWAF brings a newer version than the feed did:** the controller takes the pack back. The client follows
  when the feed has caught up.
- **A downgrade of FastWAF:** a pack from the feed stays. A pack of the controller follows the image.
- **The feed is turned off:** see [above](#turn-it-off).
- **A pinned pack** stays at its version, whatever the image has. The pin needs the feed to be on.
- **A rule set of your own** with the name of a pack is never changed by either of them. The state lists it under `notes`.
- **You delete a pack:** the controller installs the built-in version again, and the client updates it at the next check.

With `cvePacks.source: external` the controller writes no packs. `feed.enabled: true` then makes the feed the only writer.

## Network

With `networkPolicy.enabled` the client may reach DNS, the API server, and port 443 on public addresses. Private ranges are
left out, except those in `feed.source.allowedCIDRs`. `networkPolicy.feedEgress` replaces the rule for port 443, for example to
allow one mirror only. Set `networkPolicy.kubeApiCIDRs` too: while it is empty, the rule for the API server allows its ports to
every address. The client itself refuses addresses that are not public unless they are in `feed.source.allowedCIDRs`.

The client uses no proxy. In a cluster that reaches the internet only through one, use a mirror.

## Use a mirror

Copy the artifact to a registry of yours. The signature is part of it, so the key stays the same:

```sh
oras copy ghcr.io/frans-hub-io/fastwaf-feed:stable registry.example.com/security/fastwaf-feed:stable
```

```yaml
feed:
  source:
    oci: registry.example.com/security/fastwaf-feed:stable
    allowedCIDRs: [203.0.113.20/32]
```

Repeat the copy regularly: clients accept a feed for 30 days after it was built. You can also
[build a feed of your own](#build-and-sign-a-feed).

## What is checked

A check installs something only when all of this holds. Otherwise the installed rules stay in force, and the
[state](#state) says why:

- the signature over the whole document verifies with the public key;
- the feed's `sequence` is not lower than the highest one accepted before, and the same number has the same content;
- the feed has not expired;
- a pack loads without a single diagnostic, is not older than the installed version, and does not carry other content
  under the installed version. A pack that fails is skipped, the others are installed.

The client writes rule sets only in the FastWAF namespace, and only those it installed itself or took over from the
controller. A rule set of yours with the same name is left alone. The client never deletes a rule set.

## Staging

A rule is known by its content. A new one is installed with `stage: count` and blocks once it was installed for
`stagingHours`. When a new version changes a rule that blocks today, the old rule keeps blocking and the new one counts
next to it as `<id>.next` until its time comes, so an update does not open a gap. A rule that the pack itself ships with
`stage: count` keeps counting.

The change from counting to blocking happens at a check. It does not need the feed: when the source is not reachable or the
feed is refused or expired, the rules that were installed before still block once their time comes. Nothing else changes then,
and the problem stays in the [state](#state). A pack with `enabled: false`, and one pinned to another version than the installed
one, waits.

For IP reputation every address has its own window: addresses that are already blocked stay blocked, new ones count
first, and addresses that left the list are released at the next check. Addresses change hands, so this list moves on only
with a feed that is valid.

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

IP reputation needs the Enterprise image and a license that grants `feeds.ipReputation`. Without it the list is reported as a
problem and not updated; a list that is installed stays, and the CVE packs are updated as usual. The FransHub feed holds no list:
use a [feed of your own](#build-and-sign-a-feed) as the source.

The list becomes the rule set `ip-reputation`, which applies like the CVE packs: to every policy, with the same opt-out
(`virtualPatchOverrides.disabledPacks`). It compares the client address FastWAF determined, so set the
[trusted proxies](../concepts/client-ip.md) first: behind an untrusted proxy every client has the proxy's address. A list holds
at most 50,000 addresses and networks; private ranges and networks larger than /12 (IPv4) or /24 (IPv6) are refused.

## State

The client keeps its state in ConfigMap `fastwaf-feed-state`: the accepted sequence, the installed versions, when each rule
was first installed, the `problems` of the last check, and `notes` about what it left alone on purpose.

The highest accepted `sequence` is also in the annotation `fastwaf.franshub.io/feed-sequence` of each installed rule set, so it
survives a lost state. When a feed is refused as older and the problem names a rule set, look at that rule set: if it did not
come from your feed, delete it or remove its label `app.kubernetes.io/managed-by`. Rule sets with this label that the state does
not list are in the `notes`.

```sh
kubectl -n fastwaf-system get configmap fastwaf-feed-state -o jsonpath='{.data.state\.json}'
```

A check that could not use the feed still ends as a completed Job, so a cluster without internet does not collect failed ones.
Look for the reason here:

- the state above, and in Enterprise the console under **CVE packs & patches**;
- the log of the controller, once when the problems change, and the log of the last Job;
- the metrics `fastwaf_controller_feed_last_success_timestamp_seconds` and `fastwaf_controller_feed_problems`;
- the alert `FastWafRuleFeedStale`, when no check succeeded for three days ([alerts](observability.md)).

A Job fails only when the client cannot read its configuration or reach the API server.

## Build and sign a feed

`fastwaf-feed` is an Enterprise tool and is not in the image. It builds a feed from a directory of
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

The registry redirects downloads to another of its hosts, and the addresses of both change. The default network rule allows both;
a `networkPolicy.feedEgress` of your own must too.

### The FransHub feed

FransHub publishes its feed as `ghcr.io/frans-hub-io/fastwaf-feed:stable`, the default source. The
workflow `feed.yml` of the public repository builds it from `rules/cve` every week and whenever a pack changes. Before it
signs, it runs the same checks of the packs as a release: attack samples, legitimate requests and the time budget. It checks
the signature with [`rules/feed.pub`](https://github.com/frans-hub-io/fastwaf/blob/main/rules/feed.pub). The
chart ships the same key. The feed holds the CVE rule packs and no IP reputation list.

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
