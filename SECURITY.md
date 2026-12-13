# Security policy

## Reporting a vulnerability

Please report suspected vulnerabilities privately through GitHub's private vulnerability reporting:
<https://github.com/frans-hub-io/fastwaf/security/advisories/new>.
You can also write to <security@franshub.io>. Do not open a public issue or pull request for a security problem.

Include the affected version, a description of the impact and, if you can, steps to reproduce.
We acknowledge reports within 5 business days, investigate them, and coordinate a fix and a disclosure date with the
reporter. Embargoes agreed with reporters last at most 90 days.

## Response targets

Counted from the confirmation of a report:

| Severity | Fixed release |
|---|---|
| Critical | 7 days; a mitigation note within 72 hours when the fix will take longer |
| High | 30 days |
| Medium and low | next release |

These are targets, not contractual commitments.

## Supported versions

Security fixes are released for the latest minor version.

## Principles

- FastWAF treats every request, policy document, OpenAPI specification, rule file and license file as untrusted input.
- Releases are built from tagged sources; container images are published with a software bill of materials.
- Dependencies are reviewed and checked for known advisories in CI.
