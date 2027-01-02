# CI, release and scheduled automation

| Workflow | Trigger | Purpose |
|---|---|---|
| `ci.yml` | pull request, push to `main`, called by `release.yml` | fmt, clippy, tests with Envoy 1.40.2 and Traefik 3.7.20 binaries, `cargo deny`, `cargo audit`, `cargo vet`, Community dependency-tree check, direct use of the HTTP library (`check-http-imports.py`), chart check, generated docs check, fuzz targets build, workflow lint |
| `kind.yml` | manual, nightly once the repository is public | the kind gateway matrix (`tests/kind/run.sh`), one job per gateway, and the upgrade from the last release (`tests/kind/upgrade.sh`) |
| `release.yml` | tag `v*` | verifies the tag, runs `ci.yml`, builds binaries, images, chart, rule pack, checks that the image SBOM names no Enterprise crate (`sbom-no-enterprise.py`), signs and attests, publishes the GitHub release |
| `feed.yml` | pack change on `main`, weekly, manual | checks the CVE rule packs (`check-packs.sh`: the tests that `ci.yml` runs for them and `fastwaf rules gate` on every pack), then builds, signs and publishes the rule feed |
| `scheduled.yml` | daily, weekly, manual | dependency audit with an issue, CRS release watcher, keep-alive |

## Repository configuration

Secrets (names only; values are never printed and are passed to `docker/login-action` as inputs):

| Secret | Used by | Purpose |
|---|---|---|
| `DOCKERHUB_USERNAME` | `release.yml` | Docker Hub account that owns `franshub/fastwaf` |
| `DOCKERHUB_TOKEN` | `release.yml` | Docker Hub access token with read and write scope on that repository |
| `WATCHER_TOKEN` (optional) | `scheduled.yml` | fine-grained token for this repository only, with contents and pull requests write and without the workflows permission; without it the CRS pull request is opened with `GITHUB_TOKEN` and its checks do not start on their own. The pull request job checks the artifact of the check job (tag form, regular files only, nothing staged outside `rules/crs/<tag>/`) before it commits |

Settings: Actions must be allowed to create pull requests (Settings, Actions, General) for the CRS watcher; the
`supply-chain` label is created on first use; branch protection on `main` should require the `ci` jobs. Give the
`release` environment required reviewers: the `image` job waits for it, and the jobs that publish and sign the chart
and the rule pack run only after `image`, so nothing is published before the approval. Protect the `v*` and
`rules-v*` tags with a tag ruleset (only maintainers create them, nobody updates or deletes them).

The GitHub release is created by the workflow with `GITHUB_TOKEN`; the GHCR repositories `fastwaf` and
`charts/fastwaf` must allow the repository's Actions to write packages (the first push creates them).

## Cutting a release

1. Move the `Unreleased` section of `CHANGELOG.md` to `## [X.Y.Z] - YYYY-MM-DD` and set `version` in `Cargo.toml`
   (`[workspace.package]`) and `version` and `appVersion` in `deploy/helm/fastwaf/Chart.yaml`; regenerate `Cargo.lock`.
2. Merge to `main`, wait for `ci.yml` to pass.
3. Tag the merge commit `vX.Y.Z` and push the tag. `release.yml` stops at its first step if the tag is not on `main`,
   the versions differ or the changelog section is missing.
4. After the run: pull the image by digest, run the verification commands from `docs/operations/releases.md`.

## Pins

Actions and downloaded tools are pinned and listed in `pins.md`; `check-pins.sh` enforces it in CI. `tools.sh` is the
only place that downloads binaries, and it verifies a SHA-256 checksum before installing.

## Dependency updates

`renovate.json` configures Renovate (the hosted GitHub App or a self-hosted run): digests of the base images in the
`Dockerfile`, Rust crates in two groups (patch; minor and major together, because Cargo treats `0.x` minors as
breaking), GitHub Actions pinned by SHA, a `minimumReleaseAge` of 14 days (security updates are exempt), at most five
open pull requests, a Monday-morning schedule. A base-image refresh changes the image digest and therefore the image
that the next release builds; Renovate's pull request runs `ci.yml`, which does not build the image, so build it
(`docker build .` or `tests/kind/run.sh`) before merging a base-image update.

## Scheduled jobs and the 60-day rule

GitHub disables scheduled workflows of a public repository after 60 days without repository activity, and the
workflow stops silently. Three layers cover it:

1. `scheduled.yml` has a weekly `keepalive` job that calls the "enable workflow" API for every workflow that is not
   disabled by hand. Enabling a workflow counts as activity and restarts the 60-day timer. It needs only
   `actions: write`.
2. Ordinary activity (pushes, merged Renovate pull requests, the issue the audit job opens or edits, CRS pull
   requests) restarts the timer too.
3. `scripts/watch/sources.py --check-heartbeat --check-actions frans-hub-io/fastwaf` run locally warns when the local
   watcher has not completed for more than 2 days and when any workflow shows the state `disabled_inactivity`
   (needs `GITHUB_TOKEN` with read access to Actions).

If the keep-alive job itself is disabled, nothing re-enables it: layer 3 is the backstop, and re-enabling is one
`gh workflow enable scheduled.yml`. Private repositories are not subject to the rule; the workflows are written to
work the same after the repository becomes public.

## CRS watcher

`scheduled.yml` compares the newest OWASP CRS release with the highest `rules/crs/v*` directory. On a newer release it
builds `fastwaf-crs`, transpiles the new rules into `rules/crs/<tag>` and runs the go-ftw harness (`scripts/ftw/run.sh`)
with the new regression tests against the rule set that is embedded in the binary. The read-only `crs-check` job does
this with third-party data; the separate `crs-pr` job only commits the transpiled directory and the summary and opens a
pull request. Wiring the new rule set into the build (`crates/fastwaf-rules/src/crs.rs`) stays a reviewed change.
