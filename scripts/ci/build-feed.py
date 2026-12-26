#!/usr/bin/env python3
"""Builds and signs the FastWAF rule feed (docs/operations/rule-feed.md, "The document").

usage: build-feed.py --packs DIR (--previous feed.json | --first) --out DIR [--keep N] [--valid-days N]

The Ed25519 private key (PKCS#8 PEM) comes from the environment variable FEED_SIGNING_KEY. The feed is written only
when the signature verifies with the public key given by --public-key.
"""

import argparse
import base64
import datetime
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile

import yaml

MAX_FEED_BYTES = 16 * 1024 * 1024


class Loader(yaml.SafeLoader):
    """YAML 1.2 scalars: only true and false are booleans, and dates stay text."""


Loader.yaml_implicit_resolvers = {
    first: [(tag, rx) for tag, rx in rules if tag not in ("tag:yaml.org,2002:bool", "tag:yaml.org,2002:timestamp")]
    for first, rules in yaml.SafeLoader.yaml_implicit_resolvers.items()
}
Loader.add_implicit_resolver("tag:yaml.org,2002:bool", re.compile(r"^(?:true|false)$"), list("tf"))


def version(text):
    if not isinstance(text, str) or not re.fullmatch(r"[0-9]+(\.[0-9]+){1,3}", text):
        raise ValueError(f"{text!r} is not a version of two to four numbers with dots")
    parts = [int(p) for p in text.split(".")]
    return tuple(parts + [0] * (4 - len(parts)))


def canonical(doc):
    return json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def meta(doc, key):
    if not isinstance(doc, dict) or doc.get("kind") != "VirtualPatchPack":
        raise ValueError("not a VirtualPatchPack")
    return doc["metadata"][key]


def pack_versions(doc, published, keep):
    """The new pack in front of its published versions; other content needs a higher version."""
    new = version(meta(doc, "version"))
    kept = {version(meta(p, "version")): p for p in published}
    if new in kept and canonical(kept[new]) != canonical(doc):
        raise ValueError(f"version {meta(doc, 'version')} was published with other content; raise the version")
    if kept and new < max(kept):
        raise ValueError(f"version {meta(doc, 'version')} is older than a published one")
    kept[new] = doc
    return [kept[v] for v in sorted(kept, reverse=True)][:keep]


def build(packs, previous, keep, valid_days, now):
    files = sorted(pathlib.Path(packs).glob("*.yaml"))
    if not files:
        raise ValueError(f"no *.yaml in {packs}")
    if previous is not None and (previous.get("format") != 1 or previous.get("kind") != "FastWafFeed"):
        raise ValueError("the previous document is not a feed of format 1")
    old = previous["packs"] if previous else []
    out, names = [], set()
    for f in files:
        try:
            doc = yaml.load(f.read_text(encoding="utf-8"), Loader)
            name = meta(doc, "name")
            if name in names:
                raise ValueError(f"pack {name} twice")
            names.add(name)
            out += pack_versions(doc, [p for p in old if meta(p, "name") == name], keep)
        except (ValueError, KeyError, TypeError, yaml.YAMLError) as e:
            raise ValueError(f"{f}: {e}") from e
    stamp = "%Y-%m-%dT%H:%M:%SZ"
    return {
        "format": 1,
        "kind": "FastWafFeed",
        "sequence": previous["sequence"] + 1 if previous else 1,
        "createdAt": now.strftime(stamp),
        "expiresAt": (now + datetime.timedelta(days=valid_days)).strftime(stamp),
        "packs": out,
        "ipReputation": previous.get("ipReputation", []) if previous else [],
    }


def openssl(*args):
    subprocess.run(["openssl", "pkeyutl", *args], check=True, stdout=subprocess.DEVNULL)


def sign(body, key_pem, public_key):
    """The base64 text of the Ed25519 signature, verified with the public key the clusters use."""
    with tempfile.TemporaryDirectory() as tmp:
        key, doc, sig = (os.path.join(tmp, n) for n in ("key", "doc", "sig"))
        with os.fdopen(os.open(key, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
            f.write(key_pem.strip() + "\n")
        pathlib.Path(doc).write_bytes(body)
        openssl("-sign", "-rawin", "-inkey", key, "-in", doc, "-out", sig)
        openssl("-verify", "-rawin", "-pubin", "-inkey", str(public_key), "-in", doc, "-sigfile", sig)
        raw = pathlib.Path(sig).read_bytes()
    if len(raw) != 64:
        raise ValueError("the key is not an Ed25519 key")
    return base64.b64encode(raw) + b"\n"


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--packs", required=True)
    start = p.add_mutually_exclusive_group(required=True)
    start.add_argument("--previous")
    start.add_argument("--first", action="store_true")
    p.add_argument("--public-key", required=True)
    p.add_argument("--keep", type=int, default=3)
    p.add_argument("--valid-days", type=int, default=30)
    p.add_argument("--out", required=True)
    a = p.parse_args()
    key = os.environ.pop("FEED_SIGNING_KEY", "")
    if not key.strip():
        raise ValueError("FEED_SIGNING_KEY is empty")
    if a.keep < 1 or a.valid_days < 1:
        raise ValueError("--keep and --valid-days must be at least 1")
    previous = json.loads(pathlib.Path(a.previous).read_bytes()) if a.previous else None
    now = datetime.datetime.now(datetime.timezone.utc)
    feed = build(a.packs, previous, a.keep, a.valid_days, now)
    body = json.dumps(feed, separators=(",", ":"), ensure_ascii=False).encode()
    if len(body) > MAX_FEED_BYTES:
        raise ValueError("the feed is larger than clients accept")
    signature = sign(body, key, a.public_key)
    out = pathlib.Path(a.out)
    out.mkdir(parents=True)
    (out / "feed.json").write_bytes(body)
    (out / "feed.json.sig").write_bytes(signature)
    print(f"feed {feed['sequence']}: {len(feed['packs'])} packs, valid until {feed['expiresAt']}")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, OSError, subprocess.CalledProcessError) as e:
        print(f"error: {e}", file=sys.stderr)
        sys.exit(1)
