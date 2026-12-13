# Fixtures

Recorded responses used by `tests/test_sources.py` (`sources.py --fixtures fixtures --config fixtures/config.json`).
They were recorded with `--record` on 2026-12-13 and cut down: fewer feed entries, the KEV catalog reduced to
the entries of the covered products and the newest others, release notes shortened. `ghsa-spring-scan1.json`
also holds one advisory copied from `ghsa-spring-pkg0.json`, so the test covers a package found by the prefix
scan as well as by the exact package query. `config.json` is `sources.json` with one package per product.
