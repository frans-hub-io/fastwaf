"""Send a waf-comparison-project data set through a gateway and count the outcomes.

usage: python3 -I wcp-send.py <input> <member-prefix> <host> <port> <vhost> <out-dir> [workers]

<input> is the project's zip (legitimate.zip or malicious.zip) or a directory of shards written by wcp-shard.py
(one worker per shard; the member prefix is then ignored). Shards let a small pod send the corpus without the zip
and without parsing whole recording files in memory; bodies the shards keep in files are streamed from disk.

Like the project's own sender (helper.send_request), every request of every JSON file is sent once with its
method, URL, headers and body. The recorded Host header is dropped and replaced by `vhost`, the gateway's host
name for the route under test. Also dropped: Connection, Content-Length, Transfer-Encoding, Keep-Alive,
Proxy-Connection and Upgrade (the client frames the body itself). Blocked = 403 (the project's rule); every other
non-200 answer is counted separately with its source.

Source attribution: an answer is FastWAF's when it carries FastWAF's block-response headers (`x-request-id` and
`cache-control: no-store`) and one of FastWAF's block bodies: problem+json, or the built-in HTML block page that is
served for `Accept: text/html` (recognised by its fixed sentence and the request id). An answer to HEAD has no body
and is attributed by its headers. Anything else is the gateway's or the backend's.

Output: <out-dir>/summary.json (counts by `status/source`) and <out-dir>/nonok-<worker>.jsonl (one line per
request that was not answered 200: file, index, status, source, request id, method, URL, error, body size).
"""
import gzip
import http.client
import json
import multiprocessing as mp
import os
import sys
import time
import zipfile

DROP = {"host", "connection", "content-length", "transfer-encoding", "keep-alive", "proxy-connection", "upgrade"}
HTML_MARK = b"This request was blocked by the site's security policy."


def is_fastwaf(ctype, rid, nostore, body, method):
    """FastWAF's built-in block response: its headers and one of its two body flavours."""
    if not (rid and nostore):
        return False
    ct = ctype.split(";")[0].strip().lower()
    if method == "HEAD":
        return ct in ("application/problem+json", "text/html")
    if ct == "application/problem+json":
        return b'"requestId"' in body
    if ct == "text/html":
        return HTML_MARK in body and rid.encode() in body
    return False


def encode(data):
    return data.encode("utf-8") if isinstance(data, str) else json.dumps(data).encode()


def requests_from_zip(zpath, members):
    z = zipfile.ZipFile(zpath)
    for m in members:
        for i, r in enumerate(json.loads(z.read(m))):
            yield m, i, r.get("method", "GET"), r.get("url", "/"), r.get("headers") or {}, encode(r.get("data") or "")


def requests_from_shard(path):
    with gzip.open(path, "rt", encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            body = os.path.join(os.path.dirname(path), r["b"]) if "b" in r else encode(r["d"])
            yield r["f"], r["i"], r["m"], r["u"], r["h"], body


def work(args):
    source, host, port, vhost, out_dir, wid = args
    reqs = requests_from_shard(source) if isinstance(source, str) else requests_from_zip(*source)
    conn = None
    counts = {}
    sent = 0
    with open(os.path.join(out_dir, f"nonok-{wid}.jsonl"), "w") as nonok:
        for m, i, method, url, headers, body in reqs:
            hdrs = {k: v for k, v in headers.items() if k.lower() not in DROP}
            hdrs["Host"] = vhost
            size = os.path.getsize(body) if isinstance(body, str) else len(body)
            if not url.startswith("/"):
                url = "/" + url
            status, ctype, rid, err, nostore, rbody = 0, "", "", "", False, b""
            for attempt in range(3):
                try:
                    if conn is None:
                        conn = http.client.HTTPConnection(host, port, timeout=30)
                    conn.putrequest(method, url, skip_host=True, skip_accept_encoding=True)
                    for k, v in hdrs.items():
                        conn.putheader(k, v)
                    if size or method in ("POST", "PUT", "PATCH"):
                        conn.putheader("Content-Length", str(size))
                    if isinstance(body, str):
                        conn.endheaders()
                        with open(body, "rb") as f:
                            conn.send(f)
                    else:
                        conn.endheaders(body if body else None)
                    resp = conn.getresponse()
                    rbody = resp.read()
                    status = resp.status
                    ctype = resp.getheader("content-type") or ""
                    rid = resp.getheader("x-request-id") or ""
                    nostore = (resp.getheader("cache-control") or "").lower() == "no-store"
                    if (resp.getheader("connection") or "").lower() == "close":
                        conn.close()
                        conn = None
                    err = ""
                    break
                except Exception as e:
                    err = f"{type(e).__name__}: {e}"[:200]
                    if conn is not None:
                        conn.close()
                    conn = None
                    time.sleep(0.05 * (attempt + 1))
            sent += 1
            key = str(status)
            if status and status != 200:
                src = "fastwaf" if is_fastwaf(ctype, rid, nostore, rbody, method) else "other"
                key = f"{status}/{src}"
            if err:
                key = "error"
            counts[key] = counts.get(key, 0) + 1
            if status != 200:
                nonok.write(json.dumps({"file": m, "index": i, "status": status, "contentType": ctype,
                                        "source": key.split("/")[-1] if "/" in key else key,
                                        "requestId": rid, "method": method, "url": url[:300], "error": err,
                                        "bodyBytes": size}) + "\n")
    return counts, sent


def main():
    src, prefix, host, port, vhost, out_dir = sys.argv[1:7]
    workers = int(sys.argv[7]) if len(sys.argv) > 7 else 4
    os.makedirs(out_dir, exist_ok=True)
    if os.path.isdir(src):
        jobs = sorted(os.path.join(src, f) for f in os.listdir(src) if f.startswith("shard-"))
        files = None
    else:
        z = zipfile.ZipFile(src)
        members = sorted((i.file_size, i.filename) for i in z.infolist()
                         if i.filename.startswith(prefix) and i.filename.endswith(".json"))
        buckets = [[] for _ in range(workers)]
        sizes = [0] * workers
        for size, name in reversed(members):
            j = sizes.index(min(sizes))
            buckets[j].append(name)
            sizes[j] += size
        jobs = [(src, b) for b in buckets]
        files = len(members)
    t0 = time.time()
    with mp.Pool(len(jobs)) as pool:
        res = pool.map(work, [(j, host, int(port), vhost, out_dir, w) for w, j in enumerate(jobs)])
    total, counts = 0, {}
    for c, n in res:
        total += n
        for k, v in c.items():
            counts[k] = counts.get(k, 0) + v
    summary = {"files": files, "requests": total, "seconds": round(time.time() - t0, 1),
               "counts": dict(sorted(counts.items(), key=lambda kv: -kv[1]))}
    with open(os.path.join(out_dir, "summary.json"), "w") as f:
        json.dump(summary, f, indent=1)
    print(json.dumps(summary, indent=1))


if __name__ == "__main__":
    main()
