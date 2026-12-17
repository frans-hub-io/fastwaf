"""Split a waf-comparison-project zip into gzip JSON Lines shards for wcp-send.py.

usage: python3 -I wcp-shard.py <zip> <member-prefix> <out-dir> <shards>

Each line is one request: {"f": file, "i": index, "m": method, "u": url, "h": headers, "d": body}. A body
longer than 4 MiB once encoded is written to `<out-dir>/bodies/` instead and the line names it in "b" (the
legitimate set has a recorded body of over 200 MB), so the sender can stream it without holding it in memory.
Whole files go to one shard, largest first onto the smallest shard, as wcp-send.py spreads files over its workers.
Needs memory for the largest recording file (about 0.7 GB of JSON in the legitimate set); the shards then stream.
"""
import gzip
import json
import os
import sys
import zipfile

BIG = 4 << 20


def main():
    zpath, prefix, out, n = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
    os.makedirs(out, exist_ok=True)
    big = 0
    z = zipfile.ZipFile(zpath)
    members = sorted((i.file_size, i.filename) for i in z.infolist()
                     if i.filename.startswith(prefix) and i.filename.endswith(".json"))
    sizes = [0] * n
    counts = [0] * n
    outs = [gzip.open(os.path.join(out, f"shard-{k}.jsonl.gz"), "wt", compresslevel=6, encoding="utf-8")
            for k in range(n)]
    for size, name in reversed(members):
        k = sizes.index(min(sizes))
        sizes[k] += size
        for i, r in enumerate(json.loads(z.read(name))):
            line = {"f": name, "i": i, "m": r.get("method", "GET"), "u": r.get("url", "/"),
                    "h": r.get("headers") or {}, "d": r.get("data") or ""}
            data = line["d"]
            body = data.encode("utf-8") if isinstance(data, str) else json.dumps(data).encode()
            if len(body) > BIG:
                os.makedirs(os.path.join(out, "bodies"), exist_ok=True)
                line["b"] = f"bodies/{big}.bin"
                line["d"] = ""
                with open(os.path.join(out, line["b"]), "wb") as f:
                    f.write(body)
                big += 1
            outs[k].write(json.dumps(line, separators=(",", ":")) + "\n")
            counts[k] += 1
    for o in outs:
        o.close()
    print(json.dumps({"files": len(members), "requests": sum(counts), "perShard": counts, "bodyFiles": big}))


if __name__ == "__main__":
    main()
