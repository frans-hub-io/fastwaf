# FastWAF

FastWAF is a web application firewall for Kubernetes clusters that use the
[Gateway API](https://gateway-api.sigs.k8s.io/). It is written in Rust and protects HTTP traffic
in front of your services without a sidecar per workload. gRPC calls are covered at the path, header and limit
level; messages are not decoded. See [what FastWAF does not inspect](concepts/limits.md).

Your gateway (Envoy Gateway, kgateway, Istio or Traefik) calls the FastWAF data plane for every
request. The data plane decides: allow, log or block. A controller turns `FastWafPolicy` objects
into the gateway configuration and into compiled policy snapshots.

## What it does

- **Positive security model.** Import your OpenAPI (Swagger 2.0, OpenAPI 3.0 and 3.1) specifications.
  FastWAF learns which endpoints, parameters and bodies are valid and rejects the rest.
- **Signatures.** The OWASP Core Rule Set v4.31.0, translated to a native rule format, plus a
  libinjection-class SQL injection and XSS detector. Paranoia levels 1 to 4 and anomaly scoring.
- **Virtual patches, static rules, limits and local rate limits** for the cases a specification cannot express.
- **CVE rule packs**: precise rules for known vulnerabilities in products such as Strapi, which block before
  routing and are not muted by signature tuning.
- **Gateway API native.** `FastWafPolicy` is an inherited policy: attach it to a Gateway, a listener, a
  route or a route rule, and let more specific policies refine it.
- **Safe by default.** The data plane has no Kubernetes API access and no egress. Failure mode is closed.
  Blocks are 4xx responses that name neither the rule nor the product, with one request id everywhere.
- **Observable.** Prometheus metrics, JSON audit log, a Grafana dashboard and alerts, and OTLP traces and logs: a span per inspected request inside the gateway's trace, and audit events as log records with trace ids.

## Where to start

| I want to... | Read |
|---|---|
| Try FastWAF on a cluster | [Install](getting-started/install.md), then [First policy](getting-started/first-policy.md) |
| Understand how it works | [Architecture](concepts/architecture.md) and [Request pipeline](concepts/pipeline.md) |
| Use my gateway | [Gateways](gateways/index.md) |
| Look up a field | [FastWafPolicy reference](reference/fastwafpolicy.md) |
| Run it in production | [Sizing](operations/sizing.md), [Upgrades](operations/upgrades.md), [Observability](operations/observability.md) |
| Know what is not covered | [What FastWAF does not inspect](concepts/limits.md) |
| Compare editions | [Editions](editions.md) |

## Status

FastWAF 0.1 is the first release line. The API is `fastwaf.franshub.io/v1alpha1`. Items that are not part
of 0.1 are marked in the pages that mention them.

## License

FastWAF Community is licensed under the Apache License 2.0. The signature rules are translated from the
OWASP Core Rule Set, which is also Apache-2.0; see the `NOTICE` file in `rules/crs/v4.31.0/`.
Contact: info@franshub.io.
