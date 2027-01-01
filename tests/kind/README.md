# kind gateway matrix

`run.sh <gateway>` installs one supported gateway with FastWAF in a fresh kind cluster, checks
protection end to end from pods inside the cluster, writes a results file and deletes the cluster
(also on failure).

| Gateway | What gets installed |
|---|---|
| `eg` | Envoy Gateway v1.10.0 (Helm chart, CRDs applied server-side), an `EnvoyProxy` with a ClusterIP Service |
| `kgateway` | kgateway v2.5.2 (CRDs chart and controller chart), `GatewayParameters` with a ClusterIP Service |
| `istio` | Istio 1.32.0 (`base` and `istiod` charts from the release archive, Gateway API mode) |
| `traefik` | Traefik chart 42.4.3 (Traefik v3.7.20) with the Gateway API and CRD providers |

Every run uses Gateway API v1.7.0 standard CRDs, the echo backend from the Gateway API
conformance images, a curl pod and a fortio pod (images pinned by digest), the FastWAF chart from
`deploy/helm/fastwaf` (Community, NetworkPolicy on, `gatewaySelectors` for that gateway's proxy
pods) and one `FastWafPolicy`: CRS on, an OpenAPI spec from a FastWafApiSpec for `/api/*` in
`EnforceKnown`, a 64 KiB body limit. It targets the HTTPRoute `web` (host `www.example.com`);
on Istio it targets the Gateway and a second, route-level policy is added in the gateway checks.

## Requirements

Docker, kind, kubectl, helm, curl, python3 and Docker Buildx (or a prebuilt image). One cluster
of one node is created at a time and needs about 4 CPUs and 6 GB of memory. The machine running
the script must reach the kind API server (the kubeconfig from `kind get kubeconfig --internal`,
so run it from a container on the `kind` Docker network, or set `KIND_EXTERNAL_KUBECONFIG=1` to use the published API server address when the script runs on the Docker host, as the GitHub workflow does) and must be able
to `kubectl port-forward` to pods.

## Run

```sh
scripts/build-binaries.sh                 # or FASTWAF_BINARY=/path/to/fastwaf, or BUILD_IMAGE=0
tests/kind/run.sh eg
tests/kind/run.sh kgateway
tests/kind/run.sh istio
tests/kind/run.sh traefik
```

Results go to `$OUT_DIR/<gateway>/` (default `./kind-results/<gateway>/`): `results.md` (table of
scenarios with expected and observed values and PASS, FAIL or INFO), `evidence/` (raw responses,
audit lines, config dumps, glue objects), `logs/` (FastWAF logs, pods, events, policies) and the
latency smoke numbers.

| Variable | Default | Purpose |
|---|---|---|
| `KIND`, `KUBECTL`, `HELM`, `DOCKER`, `CURL`, `PYTHON` | from `PATH` | tool paths |
| `BUILDX` | `docker buildx` | e.g. a standalone `docker-buildx` binary |
| `BUILD_IMAGE` | `1` | `0` uses an existing local `FASTWAF_IMAGE` |
| `FASTWAF_IMAGE` | `fastwaf:kind` | image tag built and loaded into kind |
| `FASTWAF_BINARY` | empty | static binary copied to `dist/<arch>/fastwaf` before the build |
| `TARGET_ARCH` | host architecture | `amd64` or `arm64` |
| `ISTIO_CHARTS_DIR` | empty | `manifests/charts` of an unpacked Istio release; empty = download and verify the release archive |
| `OUT_DIR`, `WORK_DIR` | `./kind-results`, a temp dir | output and scratch directories |
| `KEEP_CLUSTER` | `0` | `1` keeps the cluster for debugging (delete it yourself) |
| `RETRY_ATTEMPTS`, `RETRY_DELAY` | `6`, `5` | network steps (image build, kind cluster creation, Gateway API CRDs, chart and release-archive downloads) are retried this many times in all (the same variables as `scripts/ci/retry.sh`), waiting `RETRY_DELAY` seconds and doubling the wait after each failure |
| `LATENCY_QPS`, `LATENCY_DURATION`, `LATENCY_CONNECTIONS` | `200`, `30s`, `8` | latency smoke |
| `FASTWAF_HELM_ARGS` | empty | extra arguments for `helm install fastwaf` |
| `GATEWAY_TLS` | `0` | `1` installs the chart with `tls.gateway.enabled=true` (Helm mode; for `istio` and `traefik` the client Secret is also created in `shop`) and, for `eg`, Envoy Gateway with `config.envoyGateway.extensionApis.enableBackend=true`; adds the gateway TLS scenarios |

`DOCKER_HOST` and other Docker settings are taken from the environment.

## Scenarios

Common to all gateways: policy `Accepted` and `fastwaf.franshub.io/Programmed`; clean request
allowed; SQLi in the query and in a JSON body blocked with `403 application/problem+json` and the
same request id in the `x-request-id` header, the body and the data-plane audit line; HTML block
page for browsers; client-sent `x-request-id` not adopted; OpenAPI conforming request allowed and
violations (type, query parameter) blocked and an unknown endpoint under `/api` left to signatures
(`EnforceKnown`); body under and over the policy limit, above the gateway buffer and with an attack
in the last form field of a 60 KB body; a benign 1.5 KB HTML string in a JSON field; WebSocket
upgrade with one echoed frame and a handshake blocked by FastWAF; unmapped route on the baseline policy; one of two data-plane replicas killed
under light load; policy update under load without dropped requests; data plane scaled to zero
(fail closed) and the request id on the gateway's own 5xx; `FastWafPolicyAffected` on the Gateway
across the gateway controller's status writes (§12 G2); policy delete removes the glue.

Client address, for every gateway and with the default configuration: a request with a spoofed
`X-Forwarded-For: 198.51.100.77` is blocked and its audit event has a `request.clientIp` other than
198.51.100.77 and `request.clientIpSource` `peer` (`client-ip-spoof`).

Rate limits, for every gateway: a per-client limit (5 per 60 s, burst 5) is added to the policy; 40 requests from the
curl pod give at least 20 answers of 429 with `Retry-After` (`rate-limit`), 10 more requests with a changing
`X-Forwarded-For` are all 429 (`rate-limit-spoof`), a request from the load generator pod, another client address,
is still 200 (`rate-limit-other`), and traffic passes again once the limit is removed (`rate-limit-removed`).

With `GATEWAY_TLS=1` the same scenarios run with mTLS between the gateway and the data plane
(so clean traffic is allowed and attacks are blocked over TLS), plus, from a probe pod that the
NetworkPolicy lets through and that carries the gateway client certificate: handshake with the
client certificate completes (`gt-mtls-ok`); no client certificate on 8081 and on 9002 is refused
(`gt-no-client-cert`, `gt-no-client-cert-9002`); plain-text connections to 8081 and 9002 are
refused (`gt-plaintext-8081`, `gt-plaintext-9002`); the data-plane handshake counters show `ok`,
`no_client_cert` and `plaintext` results (`gt-metrics-ok`, `gt-metrics-refused`); the clean and the
SQLi scenarios passed (`gt-inspected`). `GATEWAY_TLS_CLIENT_AUTH` sets `tls.gateway.clientAuth` (default `required`,
`none` for `eg`: Envoy Gateway 1.10 does not send the client certificate to ext_proc clusters, so `eg` runs with
server-authenticated TLS and the no-client-certificate checks expect the handshake to complete). With `istio` the
chart gets `tls.gateway.istio.gatewayServiceAccounts` for the gateway pods. With `eg` the active health check on the data-plane
cluster is dropped when gateway TLS is on, so `eg-health` is reported as INFO. Whether the
`kgateway` BackendConfigPolicy TLS applies to the extension's gRPC cluster is checked by
`allow` and `sqli-query` passing in this mode.

Per gateway:

- `eg`: route names in the Envoy config dump (§12 E4, HTTPRoute and GRPCRoute) and a GRPCRoute
  policy mapped by route name, listener buffer, `allow_mode_override` (E1), `shadowMode` (E3),
  health checks on the data-plane cluster, the late `x-request-id` header and `responseOverride`
  for gateway-local 5xx (E5), ReferenceGrant need for the cross-namespace data-plane backend,
  Gateway API `ExternalAuth` with the experimental CRDs at the end of the run (X1; the safe-upgrades
  ValidatingAdmissionPolicy is removed for that);
- `kgateway`: route metadata channel (K1), cross-namespace backend with and without the
  ReferenceGrant (K2), `sectionName` rule selection (K3), listener buffer (K4), explicit
  `grpcService.authority` (K5), outlier detection on the data-plane cluster; WebSocket upgrades are
  enabled with a Gateway-level `TrafficPolicy` (`httpUpgrade`), kgateway answers 403 to upgrades
  otherwise;
- `istio`: EnvoyFilter binding via initial metadata, listener buffer, route names (I1), outlier
  detection from the DestinationRule, route-level policy reported as `Programmed`;
- `traefik`: client-sent `X-Fastwaf-Tags` never reaches the backend and `X-Request-Id` is
  replaced (T1), body over `maxBodySize` answered 401 by Traefik, headers-only Middleware for a
  policy without body rules, unknown forward-auth path answers 404, manual attachment.

The latency smoke (fortio, 200 qps for 30 s, `GET /get`, before the policy and after it is
programmed) is a sanity check, not the FW-T1 benchmark: everything shares one kind node.

## Upgrade

`upgrade.sh` installs the last release (`FROM_VERSION`) from the published chart, upgrades it to the chart and image of this
repository and runs one check of the published rule feed. It then checks an unreachable source, a deleted pack, the feed turned
off and the way back to the release: all packs stay, and a rule that blocked keeps blocking. It needs internet access. Set
`FASTWAF_IMAGE` to an image that Docker already has. Results go to `$OUT_DIR/upgrade/`.
