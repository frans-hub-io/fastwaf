"""Summarize wcp-send.py runs.

usage: python3 -I summary.py legitimate <legitimate.zip> <run-dir>
       python3 -I summary.py malicious <run-dir>

legitimate: the 403 rate (the project's rule: blocked = 403), the rate of requests FastWAF blocked with any status,
every outcome, and how the FastWAF blocks spread over recording files and approximate sites.
malicious: the share of requests answered 403 by FastWAF.

Site = file name without `browsing_`, `2024_`, a trailing recorder suffix (`_al`, `_az`, `_hl`, `_mu`, `_ni`) and a
trailing `_-_<activity>`, with `_` and `-` removed. This is a heuristic: the project publishes no site key."""
import collections
import glob
import json
import re
import statistics
import sys
import zipfile

FW_CT = ("application/problem+json", "text/html")


def source(j):
    if j.get("source") == "fastwaf":
        return "fastwaf"
    if j["method"] == "HEAD" and j["requestId"] and j["contentType"].split(";")[0].strip().lower() in FW_CT:
        return "fastwaf"
    return "other"


def site(f):
    s = f[len("Legitimate/"):-len(".json")].lower()
    s = re.sub(r"^browsing_", "", s)
    s = re.sub(r"^2024_", "", s)
    s = re.sub(r"_-_.*$", "", s)
    s = re.sub(r"_(al|az|hl|mu|ni)$", "", s)
    return re.sub(r"[_\-]", "", s)


def dist(name, groups):
    rates = sorted(100 * b / t for b, t in groups.values())
    q = statistics.quantiles(rates, n=10, method="inclusive")
    zero = sum(1 for r in rates if r == 0)
    print(f"{name}: n {len(rates)}, median {statistics.median(rates):.2f} %, p90 {q[8]:.2f} %, "
          f"max {rates[-1]:.2f} %, none blocked {zero}, above 1 % {sum(1 for r in rates if r > 1)}, "
          f"above 10 % {sum(1 for r in rates if r > 10)}")


def legitimate(zpath, run):
    z = zipfile.ZipFile(zpath)
    per_file_total = {}
    for i in z.infolist():
        if i.filename.startswith("Legitimate/") and i.filename.endswith(".json"):
            per_file_total[i.filename] = len(json.loads(z.read(i.filename)))
    with open(f"{run}/summary.json") as f:
        total = json.load(f)["requests"]
    assert total == sum(per_file_total.values()), (total, sum(per_file_total.values()))
    counts = collections.Counter()
    lines = []
    for p in glob.glob(f"{run}/nonok-*.jsonl"):
        with open(p) as f:
            for line in f:
                j = json.loads(line)
                j["source"] = source(j)
                lines.append(j)
                counts["error" if j["error"] else f"{j['status']}/{j['source']}"] += 1
    counts["200"] = total - sum(counts.values())
    counts = dict(counts.most_common())
    fw = {k: v for k, v in counts.items() if k.endswith("/fastwaf")}
    b403 = counts.get("403/fastwaf", 0)
    anyb = sum(fw.values())
    other403 = counts.get("403/other", 0)
    print(f"requests {total}")
    print(f"403 from FastWAF {b403} = {100 * b403 / total:.2f} %   "
          f"(403 from anything: {b403 + other403} = {100 * (b403 + other403) / total:.2f} %)")
    print(f"any FastWAF block {anyb} = {100 * anyb / total:.2f} %   by status: {dict(sorted(fw.items()))}")
    print("all outcomes:", json.dumps(counts))
    blocks_403 = collections.Counter()
    blocks_any = collections.Counter()
    for j in lines:
        if j["source"] != "fastwaf":
            continue
        blocks_any[j["file"]] += 1
        if j["status"] == 403:
            blocks_403[j["file"]] += 1
    for label, blocks in (("403", blocks_403), ("any block", blocks_any)):
        files = {f: (blocks[f], t) for f, t in per_file_total.items()}
        sites = collections.defaultdict(lambda: [0, 0])
        for f, (b, t) in files.items():
            sites[site(f)][0] += b
            sites[site(f)][1] += t
        print(f"--- {label}")
        dist("per file", files)
        dist("per site", {k: tuple(v) for k, v in sites.items()})
        top = sorted(sites.items(), key=lambda kv: -kv[1][0])[:10]
        share = sum(v[0] for _, v in top) / max(1, sum(blocks.values()))
        print(f"top 10 sites hold {100 * share:.1f} % of these blocks: "
              + ", ".join(f"{k} {v[0]}/{v[1]}" for k, v in top))


def malicious(run):
    with open(f"{run}/summary.json") as f:
        s = json.load(f)
    total = s["requests"]
    b403 = s["counts"].get("403/fastwaf", 0)
    print(f"requests {total}; 403 from FastWAF {b403} = {100 * b403 / total:.2f} %")
    print("all outcomes:", json.dumps(s["counts"]))


if __name__ == "__main__":
    if sys.argv[1] == "legitimate":
        legitimate(sys.argv[2], sys.argv[3])
    elif sys.argv[1] == "malicious":
        malicious(sys.argv[2])
    else:
        sys.exit(__doc__)
