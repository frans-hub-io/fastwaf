# False-positive benchmark (waf-comparison-project corpus)

These scripts produce the numbers in [False positives on browser traffic](../../docs/benchmarks/false-positives.md):
they send the legitimate and malicious sets of the
[waf-comparison-project](https://github.com/openappsec/waf-comparison-project) through a gateway with a FastWAF
policy and count what FastWAF answered.

| File | What it does |
|---|---|
| `run.sh` | Local run: Envoy 1.40 in front of the FastWAF data plane over ext_proc, an echo backend, both sets sent, summaries written |
| `wcp-send.py` | Sends a set (the zip, or shards from `wcp-shard.py`) to any gateway and counts outcomes by status and source |
| `wcp-shard.py` | Splits a set into gzip JSON Lines shards, so a small pod can send it without the zip |
| `summary.py` | 403 rate, any-block rate, all outcomes, spread over recordings and sites; malicious-set block rate |
| `echo.py` | Backend that answers 200 to everything, with Nagle's algorithm off |
| `policy-default-profile.yaml` | The policy for `run.sh`: the default profile (`enforce-known`, embedded CRS v4.31.0, paranoia level 1, every other setting at its default) |
| `k8s/route-policy.yaml`, `k8s/sender.yaml` | An HTTPRoute and FastWafPolicy with the same profile, and a sender pod, for a run through a gateway in a cluster |

Python 3.9 or later with only the standard library, `curl`, and for the local run an Envoy 1.40.x binary.

## Download the corpus

The project publishes the data sets as two zip files (the links are in its README):

```sh
mkdir wcp-data && cd wcp-data
curl -fLO https://downloads.openappsec.io/waf-comparison-project/legitimate.zip
curl -fLO https://downloads.openappsec.io/waf-comparison-project/malicious.zip
sha256sum legitimate.zip malicious.zip
```

The copies measured for FastWAF 0.1:

| File | Bytes | SHA-256 | Content |
|---|---|---|---|
| `legitimate.zip` | 1 203 983 791 | `58faee18c54229759287a574f6f8cb1e3b951fa135e403ea9a679d2b18efd778` | 692 JSON files under `Legitimate/`, 1 040 242 requests, 7.3 GB unpacked |
| `malicious.zip` | 452 537 | `131314e5c13b07ec686e6b16b8010008063d977b5ff8eb552819c138c00b7b2b` | 7 JSON files under `Malicious/`, 73 924 requests |

If the published files change, the numbers change with them; compare the checksums first.

## Run locally

```sh
FASTWAF_BIN=/path/to/fastwaf FASTWAF_ENVOY_BIN=/path/to/envoy WCP_DATA_DIR=/path/to/wcp-data \
  FP_OUT_DIR=/tmp/fp-run bench/false-positives/run.sh
```

| Variable | Required | Meaning |
|---|---|---|
| `FASTWAF_BIN` | yes | `fastwaf` binary, ideally the release binary of the version you measure |
| `FASTWAF_ENVOY_BIN` | yes | Envoy 1.40.x |
| `WCP_DATA_DIR` | yes | directory with `legitimate.zip` and `malicious.zip` |
| `FP_OUT_DIR` | no | output directory, default a new temporary directory |
| `FP_POLICY` | no | dev policy file, default `policy-default-profile.yaml` |
| `FP_WORKERS` | no | parallel clients, default 4 |
| `FP_SETS` | no | `legitimate malicious` (default), or one of them |

Envoy is configured the way Envoy Gateway configures it for a FastWAF policy with the default 1 MiB body limit:
the ext_proc filter disabled in the connection manager and enabled on the route, request headers and
`BUFFERED_PARTIAL` request bodies sent to FastWAF, `failure_mode_allow: false`, path normalization, merged slashes,
escaped slashes unescaped and redirected, listener and cluster buffers of 2 MiB. The legitimate set took eight
minutes with four clients on a laptop. The zip is read one recording file at a time; the largest file (0.7 GB of
JSON) takes about 1.6 GB of memory in the client that reads it.

Output in `FP_OUT_DIR`: `legitimate-summary.txt`, `malicious-summary.txt`, the per-set directories with
`summary.json` and `nonok-*.jsonl` (every request not answered 200), the data plane's audit log `waf.log`, and
`fastwaf_requests_total` before and after each set to cross-check the client-side counts.

## Run through a gateway in a cluster

To measure a deployed FastWAF behind its real gateway:

1. Apply `k8s/route-policy.yaml` in a test namespace (`fp-bench`): change the `parentRefs` to your Gateway, and
   point the route at any backend that answers 200 to every method and path (for example the Gateway API
   conformance echo server). The policy is the default profile.
2. Split the corpus on your machine and copy it into the sender pod (`k8s/sender.yaml`; it must be allowed to reach
   the gateway):

   ```sh
   python3 -I bench/false-positives/wcp-shard.py wcp-data/legitimate.zip Legitimate/ shards-legitimate 4
   python3 -I bench/false-positives/wcp-shard.py wcp-data/malicious.zip Malicious/ shards-malicious 1
   kubectl -n fp-bench apply -f bench/false-positives/k8s/sender.yaml
   kubectl -n fp-bench exec -i fp-sender -- sh -c 'cat > /data/wcp-send.py' < bench/false-positives/wcp-send.py
   tar cf - -C shards-legitimate . | kubectl -n fp-bench exec -i fp-sender -- sh -c 'mkdir -p /data/legitimate && tar xf - -C /data/legitimate'
   tar cf - -C shards-malicious . | kubectl -n fp-bench exec -i fp-sender -- sh -c 'mkdir -p /data/malicious && tar xf - -C /data/malicious'
   ```

   The legitimate shards are about 1.5 GB, including `bodies/` (26 recorded bodies over 4 MiB, 0.5 GB). Compare
   `sha256sum` on both sides before sending.
3. Send, with the gateway's Service as host and `fp.example.com` as the virtual host, detached from the `kubectl`
   session (the run outlasts most exec streams); `/data/out-legitimate/summary.json` appears when it ends:

   ```sh
   kubectl -n fp-bench exec fp-sender -- sh -c 'nohup python3 -I /data/wcp-send.py /data/legitimate - \
     <gateway-service>.<namespace>.svc 80 fp.example.com /data/out-legitimate > /data/legitimate.log 2>&1 &'
   ```

4. Copy `/data/out-legitimate` back (`kubectl exec ... tar cf - -C /data out-legitimate | tar xf -`) and run
   `python3 -I bench/false-positives/summary.py legitimate wcp-data/legitimate.zip out-legitimate`.

One sender pod with four clients (1.5 CPU, 512 MiB) keeps a data-plane pod limited to one CPU busy: the legitimate
set took 20 minutes there, and the pod shed about 150 requests with 503 that an unloaded data plane decides
normally. Delete the sender pod and the test route afterwards.

## What is counted

The denominator is every request sent. Blocked, by the project's rule, is a 403 answer; because an operator sees
every block, `summary.py` also gives the share of requests FastWAF blocked with any status (403, 400, 413, 431,
503). An answer is FastWAF's when it has FastWAF's block-response headers (`x-request-id`,
`cache-control: no-store`) and FastWAF's body (problem+json, or the HTML block page served for `Accept: text/html`);
answers to `HEAD` have no body and are attributed by their headers. Answers from the gateway itself (for example
Envoy's 307 escaped-slash redirect or its own 400s) and errors are counted, but not as FastWAF blocks.

The sender follows the project's own sender: the recorded method, URL, headers and body of every request, the
recorded `Host` replaced by the virtual host, and `Connection`, `Content-Length`, `Transfer-Encoding`,
`Keep-Alive`, `Proxy-Connection` and `Upgrade` dropped so the client frames the request itself. A request that fails
to connect is retried twice and then counted as `error`.

The defaults for browser traffic were chosen on this corpus, so it is not an independent test of them; see the
in-sample disclosure in [False positives on browser traffic](../../docs/benchmarks/false-positives.md).
