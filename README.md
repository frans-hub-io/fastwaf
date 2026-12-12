# FastWAF

API-first web application firewall for Kubernetes Gateway API, written in Rust.

Work in progress; not ready for use.

FastWAF Community is licensed under the Apache License 2.0 (see `LICENSE`).

## Crates

- `fastwaf-core`: data-plane core API (ids, request model, phase API, decisions, plugin traits); no I/O.
- `fastwaf-ir`: intermediate representation, canonical JSON and digests, IR self-checks.
- `fastwaf-snapshot`: snapshot manifest and the atomic snapshot store.
