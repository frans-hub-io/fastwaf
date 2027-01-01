# Source watcher

`sources.py` collects new vulnerability information for the covered products and writes a digest. It uses only the
Python 3 standard library and needs no tokens in files.

| Source | What it reads |
|---|---|
| GitHub Advisory Database | REST `GET /advisories` per package of `sources.json`: frameworks of Java, .NET, PHP, Ruby, Python, Node.js and Go, and products such as Keycloak, Grafana, Argo CD, Gitea, Langflow and LiteLLM. For Spring also every `org.springframework*` package from a scan of recent Maven advisories |
| WordPress, Drupal, GitLab | the vendors' security feeds: WordPress core security posts, Drupal core security advisories (risk level maps to severity), GitLab patch release tables (CE and CE/EE rows) |
| CISA KEV | the Known Exploited Vulnerabilities catalog, matched to the covered products, plus other entries that look HTTP reachable (keyword match, listed apart) |
| OWASP CRS | GitHub releases newer than the rule set in `rules/crs/` |
| NVD | CVE API 2.0, only to enrich new entries that carry a CVE id: CISA KEV entries (whose catalog has no severity) and entries without a severity or attack vector. At most `nvd.max_lookups` lookups a run, paced for the public rate limit (`NVD_API_KEY` raises it). An NVD failure is shown in the digest and does not fail the run |

An item is listed when it is new since the last run (an id that was not reported before, inside the lookback window),
rated high or critical (KEV entries count as exploited; vendor posts without a rating are listed apart), and reachable
over HTTP: a CVSS attack vector of network, or a web application. Items with no vector are kept and marked. A product with
`min_severity` in `sources.json` has its own threshold: for most applications only critical entries are listed.

```sh
scripts/watch/sources.py --dry-run                    # print the digest, write nothing
scripts/watch/sources.py                              # write digest, state and heartbeat
scripts/watch/sources.py --check-heartbeat            # exit 3 and warn when the heartbeat is too old
GITHUB_TOKEN=... scripts/watch/sources.py --check-actions OWNER/REPO
GITHUB_TOKEN=... scripts/watch/sources.py --issues OWNER/REPO   # also open one issue per new entry
```

The workflow `scheduled` runs this every six hours (job `cve-watch`) with `--issues` and `--from-issues`. It keeps no files: with
`--from-issues` the watcher reads from the issues of the repository what it reported before, and it trusts only the issues of
`github-actions[bot]`. Run the workflow by hand with the job `cve` to see what is new without opening issues. An issue is not a
statement that FastWAF is open to the vulnerability; it asks a person to check.

With `--issues`, every new entry (merged by CVE) becomes one issue in the given repository, labelled `triage`,
`severity/<level>`, `product/<name>` and, when it applies, `exploited`. At most `issues.weekly_cap` issues (20 in `sources.json`)
are opened in any seven days; the rest are opened in later runs, exploited entries first, then critical, then high. Entries of
products that are not in `sources.json` stay in the digest (`issues.other`). An issue that cannot be opened stays queued and the run exits with status 1. The token needs
permission to create issues in that repository.

`GITHUB_TOKEN` is optional; without it the GitHub API allows 60 requests an hour and a full run needs about twenty.
Files go to `$FASTWAF_WATCH_DIR` (default `~/.local/state/fastwaf-watch`): `digests/digest-<time>.md`,
`digests/latest.md`, `state.json` (ids already reported) and `heartbeat` (time of the last run in which every source
answered). The configuration is `sources.json`; the products, packages, feed addresses and the thresholds live there.

Exit status: 0 success, 1 a source failed (the heartbeat is not updated), 2 usage or configuration error, 3 the
heartbeat was older than 48 hours (the run still completes and catches up; the next run returns 0).

To run it somewhere else, for example from cron:

```sh
17 6 * * * /path/to/fastwaf/scripts/watch/sources.py || echo "watcher failed or stale" | mail -s watcher you@example.com
```

## Tests

```sh
python3 -I -m unittest discover -s scripts/watch/tests -v
```

The tests replay the recorded responses in `fixtures/` (see `fixtures/README.md`); `--fixtures DIR` does the same from
the command line, and `--record DIR` saves live responses in the same layout.
