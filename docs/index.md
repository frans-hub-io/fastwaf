---
hide:
  - navigation
---

<div class="fw-hero" markdown>

<p class="fw-hero__eyebrow">FastWAF by FransHub</p>

# FastWAF documentation

FastWAF is a web application firewall for Kubernetes clusters that use the
[Gateway API](https://gateway-api.sigs.k8s.io/). It is written in Rust and protects HTTP traffic in front of your
services without a sidecar per workload. Your gateway (Envoy Gateway, kgateway, Istio or Traefik) calls the FastWAF
data plane for every request, and the data plane decides: allow, log or block. A controller turns `FastWafPolicy`
objects into the gateway configuration and into compiled policy snapshots. The Community edition is open source
(Apache-2.0).

<div class="fw-hero__actions" markdown>
[Get started :material-arrow-right:](getting-started/install.md){ .md-button .md-button--primary }
[Concepts](concepts/architecture.md){ .md-button }
[Reference](reference/fastwafpolicy.md){ .md-button }
</div>

</div>

## Why FastWAF

<div class="grid cards fw-cards" markdown>

-   :material-check-decagram-outline:{ .fw-card__icon } **Positive security model**

    Import your OpenAPI (Swagger 2.0, OpenAPI 3.0 and 3.1) specifications. FastWAF learns which endpoints,
    parameters and bodies are valid and rejects the rest.

-   :material-shield-bug-outline:{ .fw-card__icon } **Signatures and CVE packs**

    The OWASP Core Rule Set v4.31.0 in a native rule format, paranoia levels 1 to 4 and anomaly scoring, plus
    precise rule packs for known vulnerabilities in products such as Strapi.

-   :material-gate:{ .fw-card__icon } **Gateway API native**

    `FastWafPolicy` is an inherited policy: attach it to a Gateway, a listener, a route or a route rule, and let
    more specific policies refine it.

-   :material-lock-outline:{ .fw-card__icon } **Safe by default**

    The data plane has no Kubernetes API access and no egress. Failure mode is closed. Blocks are 4xx responses
    that name neither the rule nor the product, with one request id everywhere.

-   :material-chart-line:{ .fw-card__icon } **Observable**

    Prometheus metrics, a JSON audit log, a Grafana dashboard and alerts, and OTLP traces and logs: a span per
    inspected request inside the gateway's trace.

-   :material-license:{ .fw-card__icon } **Open core**

    Community is Apache-2.0. All protection is in it. Enterprise adds management: a console with single
    sign-on, SIEM export, shared limits and an automatic rule feed, activated by an offline signed license file.

</div>

## Start here

<div class="grid cards fw-cards" markdown>

-   :material-rocket-launch-outline:{ .fw-card__icon } **[Install](getting-started/install.md)**

    Install FastWAF with Helm on a cluster with a Gateway API gateway.

-   :material-file-document-edit-outline:{ .fw-card__icon } **[First policy](getting-started/first-policy.md)**

    Attach a `FastWafPolicy` to a route and import an OpenAPI specification.

-   :material-block-helper:{ .fw-card__icon } **[Verify a block](getting-started/verify-block.md)**

    Send a request that FastWAF blocks and find it by request id.

-   :material-sitemap-outline:{ .fw-card__icon } **[Architecture](concepts/architecture.md)**

    The controller, the data plane and how the gateway calls them.

-   :material-pipe:{ .fw-card__icon } **[Request pipeline](concepts/pipeline.md)**

    The steps a request goes through and which one decides.

-   :material-eye-off-outline:{ .fw-card__icon } **[What FastWAF does not inspect](concepts/limits.md)**

    gRPC messages, WebSocket frames, response bodies, layer 3 and 4 DDoS and bots.

</div>

## Gateways and reference

<div class="grid cards fw-cards" markdown>

-   :material-gate:{ .fw-card__icon } **[Gateways](gateways/index.md)**

    Envoy Gateway, kgateway, Istio, Traefik and Gateway API `ExternalAuth`.

-   :material-file-code-outline:{ .fw-card__icon } **[FastWafPolicy](reference/fastwafpolicy.md)**

    Every field of the policy.

-   :material-code-json:{ .fw-card__icon } **[OpenAPI extensions](reference/openapi-extensions.md)**

    The `x-fastwaf-*` extensions and their JSON Schema.

-   :material-ship-wheel:{ .fw-card__icon } **[Helm values](reference/helm-values.md)**

    Every value of the chart.

-   :material-chart-bar:{ .fw-card__icon } **[Metrics](reference/metrics.md)**

    Prometheus metrics of the controller and the data plane.

-   :material-book-open-variant-outline:{ .fw-card__icon } **[Rule catalog](reference/rule-catalog.md)**

    One card per rule, with plain-language text and tuning snippets.

</div>

## Operate

<div class="grid cards fw-cards" markdown>

-   :material-gauge:{ .fw-card__icon } **[Sizing and limits](operations/sizing.md)**

    Defaults, autoscaling and measured memory.

-   :material-update:{ .fw-card__icon } **[Upgrades](operations/upgrades.md)**

    What to check before moving to a new release.

-   :material-certificate-outline:{ .fw-card__icon } **[Releases and verification](operations/releases.md)**

    Signed images, chart and rule pack, SBOMs and provenance.

-   :material-chart-timeline-variant:{ .fw-card__icon } **[Observability](operations/observability.md)**

    Metrics, audit log, dashboard, alerts and OTLP.

-   :material-tune-variant:{ .fw-card__icon } **[Tuning false positives](operations/tuning-exclusions.md)**

    Exclusions and relaxations for rules that block legitimate traffic.

-   :material-swap-horizontal:{ .fw-card__icon } **[Migrating from ingress-nginx](operations/migrate-ingress-nginx.md)**

    Translate ModSecurity annotations into `FastWafPolicy` objects.

-   :material-monitor-dashboard:{ .fw-card__icon } **[Console (Enterprise)](operations/console.md)**

    Read-only management console for one cluster.

-   :material-robot-outline:{ .fw-card__icon } **[MCP server for AI agents](operations/mcp.md)**

    `fastwaf mcp`: coding agents list policies, read effective settings, test requests and explain blocks, read-only
    with your kubeconfig.

-   :material-compare-horizontal:{ .fw-card__icon } **[Editions](editions.md)**

    What Community and Enterprise include.

</div>

## Conventions in these pages

- FastWAF 0.1 is the first release line. The API is `fastwaf.franshub.io/v1alpha1`. Items that are not part of 0.1 are
  marked in the pages that mention them. See the [release notes](release-notes.md).
- Example host names use `example.com`, example addresses `198.51.100.0/24` and `203.0.113.0/24`.
- The signature rules are translated from the OWASP Core Rule Set, which is also Apache-2.0; see the `NOTICE` file in
  `rules/crs/v4.31.0/`. Contact: [info@franshub.io](mailto:info@franshub.io).
