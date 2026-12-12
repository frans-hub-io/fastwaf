# Security policy

## Reporting a vulnerability

Please report suspected vulnerabilities privately by e-mail to **info@franshub.io**.
Do not open a public issue or pull request for a security problem.

Include the affected version, a description of the impact and, if you can, steps to reproduce.
We acknowledge reports, investigate them, and coordinate a fix and a disclosure date with the reporter.

## Supported versions

Security fixes are released for the latest minor version.

## Principles

- FastWAF treats every request, policy document, OpenAPI specification, rule file and license file as untrusted input.
- Releases are built from tagged sources; container images are published with a software bill of materials.
- Dependencies are reviewed and checked for known advisories in CI.
