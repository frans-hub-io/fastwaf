#!/usr/bin/env python3
"""Pulls vulnerability sources for the covered products and writes a markdown digest.

Sources: GitHub Advisory Database (REST, per package), the WordPress, Drupal and GitLab security feeds,
the CISA Known Exploited Vulnerabilities catalog and OWASP CRS releases. Python 3 standard library only.

Only items that are new since the last run, rated high or critical (or exploited, or without a machine
readable rating) and reachable over HTTP (CVSS attack vector network, or a web application) are listed.
A heartbeat file holds the time of the last run in which every source answered; the script exits with
status 3 and a warning when that time is older than two days.

Exit status: 0 success, 1 a source failed, 2 usage or configuration error, 3 stale heartbeat.
An optional GITHUB_TOKEN environment variable raises the GitHub API rate limit, and NVD_API_KEY the NVD one;
nothing is read from files. NVD only enriches entries (severity and attack vector); an NVD failure is reported in
the digest but does not fail the run.
"""

import argparse
import datetime as dt
import email.utils
import html
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]
USER_AGENT = "fastwaf-source-watcher/1"
SEVERITY_RANK = {"unknown": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
EXIT_OK, EXIT_SOURCE, EXIT_USAGE, EXIT_STALE = 0, 1, 2, 3
ATOM = "{http://www.w3.org/2005/Atom}"


class WatchError(Exception):
    pass


def parse_time(text):
    text = text.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    value = dt.datetime.fromisoformat(text)
    if value.tzinfo is None:
        value = value.replace(tzinfo=dt.timezone.utc)
    return value.astimezone(dt.timezone.utc)


def iso(value):
    return value.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_rfc2822(text):
    value = email.utils.parsedate_to_datetime(text.strip())
    if value.tzinfo is None:
        value = value.replace(tzinfo=dt.timezone.utc)
    return value.astimezone(dt.timezone.utc)


class Fetcher:
    def __init__(self, fixtures=None, record=None, token=None, retries=3, timeout=45, nvd_key=None):
        self.fixtures = Path(fixtures) if fixtures else None
        self.nvd_key = nvd_key
        self.record = Path(record) if record else None
        self.token = token
        self.retries = retries
        self.timeout = timeout
        self.posted = []

    def post_json(self, url, payload):
        if self.fixtures:
            self.posted.append((url, payload))
            number = len(self.posted)
            return {"number": number, "html_url": f"https://github.com/fixture/issues/{number}"}
        if not self.token:
            raise WatchError("GITHUB_TOKEN is required to open issues")
        headers = {
            "User-Agent": USER_AGENT,
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "Authorization": "Bearer " + self.token,
            "Content-Type": "application/json",
        }
        request = urllib.request.Request(url, data=json.dumps(payload).encode("utf-8"), headers=headers, method="POST")
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                return json.loads(response.read())
        except urllib.error.HTTPError as error:
            raise WatchError(f"HTTP {error.code} for {redact(url)}")
        except (urllib.error.URLError, TimeoutError, OSError) as error:
            raise WatchError(f"{type(error).__name__} for {redact(url)}: {error}")

    def get(self, key, url):
        if self.fixtures:
            path = self.fixtures / key
            if not path.is_file():
                raise WatchError(f"no fixture {path}")
            return path.read_bytes()
        headers = {"User-Agent": USER_AGENT, "Accept": "*/*"}
        host = urllib.parse.urlparse(url).hostname
        if host == "api.github.com":
            headers["Accept"] = "application/vnd.github+json"
            headers["X-GitHub-Api-Version"] = "2022-11-28"
            if self.token:
                headers["Authorization"] = "Bearer " + self.token
        if host == "services.nvd.nist.gov" and self.nvd_key:
            headers["apiKey"] = self.nvd_key
        last = None
        for attempt in range(self.retries):
            try:
                request = urllib.request.Request(url, headers=headers)
                with urllib.request.urlopen(request, timeout=self.timeout) as response:
                    body = response.read()
                if self.record:
                    self.record.mkdir(parents=True, exist_ok=True)
                    (self.record / key).write_bytes(body)
                return body
            except urllib.error.HTTPError as error:
                last = f"HTTP {error.code} for {redact(url)}"
                if error.code in (403, 429) and host == "api.github.com" and not self.token:
                    last += " (rate limit? set GITHUB_TOKEN)"
                if error.code in (401, 403, 404, 422):
                    break
            except (urllib.error.URLError, TimeoutError, OSError) as error:
                last = f"{type(error).__name__} for {redact(url)}: {error}"
            time.sleep(2 ** attempt)
        raise WatchError(last or f"cannot fetch {redact(url)}")


def redact(url):
    parts = urllib.parse.urlsplit(url)
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))


def vectors(advisory):
    found = []
    cvss = advisory.get("cvss") or {}
    if cvss.get("vector_string"):
        found.append(cvss["vector_string"])
    for entry in (advisory.get("cvss_severities") or {}).values():
        if entry and entry.get("vector_string"):
            found.append(entry["vector_string"])
    return found


def reach_of(advisory):
    found = vectors(advisory)
    if not found:
        return "unknown"
    return "network" if any("/AV:N" in v or v.startswith("AV:N") for v in found) else "other"


def ghsa_items(advisories, product, packages, prefixes, cutoff):
    items = []
    for advisory in advisories:
        if advisory.get("withdrawn_at"):
            continue
        published = parse_time(advisory["published_at"])
        if published < cutoff:
            continue
        names = {v["package"]["name"] for v in advisory.get("vulnerabilities", []) if v.get("package")}
        matched = sorted(n for n in names if n in packages or any(n.startswith(p) for p in prefixes))
        if not matched:
            continue
        ranges = []
        for vulnerability in advisory["vulnerabilities"]:
            if vulnerability["package"]["name"] in matched:
                ranges.append(
                    f"{vulnerability['package']['name']} {vulnerability.get('vulnerable_version_range') or '?'}"
                    f" (fixed {vulnerability.get('first_patched_version') or 'n/a'})"
                )
        items.append(
            {
                "source": "GHSA",
                "key": advisory["ghsa_id"],
                "ids": [advisory["ghsa_id"]] + ([advisory["cve_id"]] if advisory.get("cve_id") else []),
                "cve": advisory.get("cve_id"),
                "title": advisory.get("summary", ""),
                "product": product["name"],
                "severity": advisory.get("severity") or "unknown",
                "reach": reach_of(advisory),
                "published": iso(published),
                "url": advisory.get("html_url", ""),
                "detail": "; ".join(dict.fromkeys(ranges))[:300],
                "exploited": False,
            }
        )
    return items


def fetch_ghsa(fetcher, cfg, product, cutoff):
    spec = product["ghsa"]
    base = cfg["ghsa"]["url"]
    per_page = cfg["ghsa"].get("per_page", 100)
    packages = set(spec.get("packages", []))
    prefixes = list(spec.get("package_prefixes", []))
    items = []
    for index, package in enumerate(sorted(packages)):
        query = urllib.parse.urlencode(
            {"ecosystem": spec["ecosystem"], "affects": package, "per_page": per_page, "sort": "published", "direction": "desc"}
        )
        body = fetcher.get(f"ghsa-{product['id']}-pkg{index}.json", f"{base}?{query}")
        items += ghsa_items(json.loads(body), product, packages, prefixes, cutoff)
    if prefixes:
        for page in range(1, cfg["ghsa"].get("max_pages", 5) + 1):
            query = urllib.parse.urlencode(
                {"ecosystem": spec["ecosystem"], "per_page": per_page, "page": page, "sort": "published", "direction": "desc"}
            )
            body = fetcher.get(f"ghsa-{product['id']}-scan{page}.json", f"{base}?{query}")
            advisories = json.loads(body)
            items += ghsa_items(advisories, product, packages, prefixes, cutoff)
            if len(advisories) < per_page or parse_time(advisories[-1]["published_at"]) < cutoff:
                break
    return items


CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}")


def rss_items(body):
    root = ET.fromstring(body)
    for item in root.iter("item"):
        yield {
            "title": (item.findtext("title") or "").strip(),
            "link": (item.findtext("link") or "").strip(),
            "date": (item.findtext("pubDate") or "").strip(),
            "description": item.findtext("description") or "",
            "categories": [c.text or "" for c in item.findall("category")],
        }


def fetch_wordpress(fetcher, product, cutoff):
    body = fetcher.get(f"feed-{product['id']}.xml", product["feed"]["url"])
    items = []
    for entry in rss_items(body):
        published = parse_rfc2822(entry["date"])
        if published < cutoff:
            continue
        title = html.unescape(entry["title"])
        items.append(
            {
                "source": "WordPress feed",
                "key": entry["link"],
                "ids": [entry["link"].rstrip("/").rsplit("/", 1)[-1]],
                "cve": None,
                "title": title,
                "product": product["name"],
                "severity": "critical" if re.search(r"\bcritical\b", title, re.I) else "unknown",
                "reach": "web application",
                "published": iso(published),
                "url": entry["link"],
                "detail": "severity is not published in the feed; read the release post",
                "exploited": False,
            }
        )
    return items


DRUPAL_RISK = {"highly critical": "critical", "critical": "high"}


def fetch_drupal(fetcher, product, cutoff):
    body = fetcher.get(f"feed-{product['id']}.xml", product["feed"]["url"])
    items = []
    for entry in rss_items(body):
        match = re.match(r"^Drupal core - (.+?) - (.+?) - (SA-CORE-\d{4}-\d+)\s*$", html.unescape(entry["title"]))
        if not match:
            continue
        published = parse_rfc2822(entry["date"])
        if published < cutoff:
            continue
        risk, kind, advisory_id = match.groups()
        cves = sorted(set(CVE_RE.findall(html.unescape(entry["description"]))))
        items.append(
            {
                "source": "Drupal feed",
                "key": advisory_id,
                "ids": [advisory_id] + cves,
                "cve": cves[0] if cves else None,
                "title": f"Drupal core: {kind}",
                "product": product["name"],
                "severity": DRUPAL_RISK.get(risk.lower(), risk.lower().replace(" ", "-")),
                "reach": "web application",
                "published": iso(published),
                "url": entry["link"],
                "detail": f"Drupal risk level: {risk}",
                "exploited": False,
            }
        )
    return items


GITLAB_ROW = re.compile(
    r'<tr>\s*<td><a href="[^"#]*#(?P<anchor>cve-[0-9-]+?)---[^"]*">(?P<title>.*?)</a></td>\s*<td>(?P<severity>[A-Za-z]+)</td>',
    re.S,
)


def fetch_gitlab(fetcher, product, cutoff):
    body = fetcher.get(f"feed-{product['id']}.xml", product["feed"]["url"])
    root = ET.fromstring(body)
    items = []
    for entry in root.iter(ATOM + "entry"):
        published = parse_time(entry.findtext(ATOM + "published") or entry.findtext(ATOM + "updated"))
        if published < cutoff:
            continue
        link = entry.find(ATOM + "link")
        url = link.get("href") if link is not None else ""
        release = (entry.findtext(ATOM + "title") or "").strip()
        content = entry.findtext(ATOM + "content") or ""
        for row in GITLAB_ROW.finditer(content):
            title = html.unescape(re.sub(r"<[^>]+>", "", row.group("title"))).strip()
            if re.search(r"impacts GitLab EE\s*$", title):
                continue
            cve = row.group("anchor").upper()
            items.append(
                {
                    "source": "GitLab feed",
                    "key": f"gitlab:{cve}",
                    "ids": [cve],
                    "cve": cve,
                    "title": title,
                    "product": product["name"],
                    "severity": row.group("severity").lower(),
                    "reach": "web application",
                    "published": iso(published),
                    "url": f"{url}#{row.group('anchor')}",
                    "detail": release,
                    "exploited": False,
                }
            )
    return items


def kev_matches(entry, rules):
    vendor = entry.get("vendorProject", "").lower()
    name = entry.get("product", "").lower()
    for rule in rules:
        if rule.get("vendor", "").lower() in vendor and rule.get("product", "").lower() in name:
            return True
    return False


def fetch_kev(fetcher, cfg, cutoff):
    spec = cfg["kev"]
    body = fetcher.get("kev.json", spec["url"])
    catalog = json.loads(body)
    keywords = re.compile("|".join(spec.get("http_keywords", ["http"])), re.I)
    covered, other = [], []
    for entry in catalog.get("vulnerabilities", []):
        added = parse_time(entry["dateAdded"])
        if added < cutoff - dt.timedelta(days=1):
            continue
        product = next((p for p in cfg["products"] if kev_matches(entry, p.get("kev", []))), None)
        text = f"{entry.get('vulnerabilityName', '')} {entry.get('shortDescription', '')}"
        item = {
            "source": "CISA KEV",
            "key": "kev:" + entry["cveID"],
            "ids": [entry["cveID"]],
            "cve": entry["cveID"],
            "title": entry.get("vulnerabilityName", ""),
            "product": product["name"] if product else f"{entry.get('vendorProject', '')} {entry.get('product', '')}".strip(),
            "severity": "critical",
            "reach": "network" if product else "network (keyword match)",
            "published": iso(added),
            "url": f"https://nvd.nist.gov/vuln/detail/{entry['cveID']}",
            "detail": "exploited in the wild"
            + ("; ransomware use: known" if entry.get("knownRansomwareCampaignUse") == "Known" else ""),
            "exploited": True,
        }
        if product:
            covered.append(item)
        elif (
            spec.get("other", False)
            and keywords.search(text)
            and not any(v.lower() in entry.get("vendorProject", "").lower() for v in spec.get("other_exclude_vendors", []))
        ):
            item["tier"] = "other"
            other.append(item)
    return covered + other[: spec.get("max_other", 25)]


def version_key(tag):
    return tuple(int(part) for part in re.findall(r"\d+", tag))


def repo_crs_version():
    base = REPO_ROOT / "rules" / "crs"
    if not base.is_dir():
        return None
    versions = [p.name for p in base.iterdir() if p.is_dir() and re.fullmatch(r"v\d+\.\d+\.\d+", p.name)]
    return max(versions, key=version_key) if versions else None


def fetch_crs(fetcher, cfg, cutoff):
    body = fetcher.get("crs.json", cfg["crs"]["url"])
    current = repo_crs_version()
    items = []
    for release in json.loads(body):
        if release.get("draft") or release.get("prerelease"):
            continue
        published = parse_time(release["published_at"])
        if published < cutoff:
            continue
        tag = release["tag_name"]
        newer = current is None or version_key(tag) > version_key(current)
        items.append(
            {
                "source": "CRS release",
                "key": "crs:" + tag,
                "ids": [tag],
                "cve": None,
                "title": release.get("name") or tag,
                "product": "OWASP CRS",
                "severity": "info",
                "reach": "n/a",
                "published": iso(published),
                "url": release.get("html_url", ""),
                "detail": f"repository carries {current or 'none'}" + ("" if newer else "; not newer"),
                "exploited": False,
                "newer": newer,
            }
        )
    return items


def nvd_metrics(body, cve):
    data = json.loads(body)
    for entry in data.get("vulnerabilities", []):
        record = entry.get("cve", {})
        if record.get("id") != cve:
            continue
        metrics = record.get("metrics", {})
        for name in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
            rows = metrics.get(name) or []
            rows = sorted(rows, key=lambda r: r.get("type") != "Primary")
            for row in rows:
                cvss = row.get("cvssData", {})
                if cvss.get("baseSeverity") and cvss.get("vectorString"):
                    return cvss["baseSeverity"].lower(), cvss["vectorString"], cvss.get("baseScore")
        return None
    return None


def enrich_nvd(fetcher, cfg, items, skipped):
    spec = cfg.get("nvd")
    if not spec:
        return items, None
    limit = int(spec.get("max_lookups", 15))
    delay = float(spec.get("delay_seconds_with_key" if fetcher.nvd_key else "delay_seconds", 6.5))
    wanted = [i for i in items if i.get("cve") and (i["severity"] == "unknown" or "unknown" in i["reach"] or i["source"] == "CISA KEV")]
    looked, failed, kept = 0, None, []
    done = {}
    for item in wanted[:limit]:
        cve = item["cve"]
        if cve in done:
            continue
        if looked and not fetcher.fixtures:
            time.sleep(delay)
        looked += 1
        try:
            done[cve] = nvd_metrics(fetcher.get(f"nvd-{cve}.json", f"{spec['url']}?cveId={cve}"), cve)
        except (WatchError, json.JSONDecodeError, KeyError, ValueError, TypeError, AttributeError) as error:
            failed = f"{type(error).__name__}: {error}"
            break
    for item in items:
        found = done.get(item.get("cve"))
        if found:
            severity, vector, score = found
            if item["severity"] == "unknown" or item["source"] == "CISA KEV":
                item["severity"] = severity if severity in SEVERITY_RANK else item["severity"]
            network = "/AV:N" in vector or vector.startswith("AV:N")
            if "unknown" in item["reach"] or item.get("tier") == "other":
                item["reach"] = "network (NVD)" if network else "other (NVD)"
            item["detail"] = (item.get("detail") or "") + (f"; " if item.get("detail") else "") + f"NVD {score} {vector}"
            if not item["exploited"]:
                if SEVERITY_RANK.get(item["severity"], 0) < threshold(cfg, item):
                    skipped["below threshold"] += 1
                    continue
                if not network:
                    skipped["not HTTP reachable"] += 1
                    continue
            elif item.get("tier") == "other" and not network:
                skipped["not HTTP reachable"] += 1
                continue
        kept.append(item)
    left = max(0, len({i["cve"] for i in wanted}) - len(done))
    status = f"FAILED ({failed}); {len(done)} enriched" if failed else f"ok, {len(done)} enriched" + (f", {left} over the limit" if left else "")
    return kept, status


class State:
    def __init__(self, directory):
        self.directory = Path(directory)
        self.path = self.directory / "state.json"
        self.heartbeat = self.directory / "heartbeat"
        self.data = {"version": 1, "last_success": None, "seen": {}}
        if self.path.is_file():
            self.data = json.loads(self.path.read_text(encoding="utf-8"))

    def heartbeat_time(self):
        if not self.heartbeat.is_file():
            return None
        text = self.heartbeat.read_text(encoding="utf-8").strip()
        return parse_time(text) if text else None

    def save(self, now, success):
        self.directory.mkdir(parents=True, exist_ok=True)
        horizon = now - dt.timedelta(days=180)
        self.data["seen"] = {k: v for k, v in self.data["seen"].items() if parse_time(v) >= horizon}
        if success:
            self.data["last_success"] = iso(now)
        write_atomic(self.path, json.dumps(self.data, indent=2, sort_keys=True) + "\n")
        if success:
            write_atomic(self.heartbeat, iso(now) + "\n")


def write_atomic(path, text):
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(text, encoding="utf-8")
    os.replace(temporary, path)


def heartbeat_status(state, now, max_age):
    beat = state.heartbeat_time()
    if beat is None:
        return None, "no heartbeat yet: the watcher has never completed a run here"
    age = now - beat
    if age > max_age:
        days = age.total_seconds() / 86400
        return True, f"heartbeat is {days:.1f} days old (last successful run {iso(beat)}); the limit is {max_age.total_seconds() / 3600:.0f} hours"
    return False, f"heartbeat ok: last successful run {iso(beat)}"


def collect(cfg, fetcher, cutoff, now):
    items, errors = [], {}
    jobs = []
    for product in cfg["products"]:
        if "ghsa" in product:
            jobs.append((f"GHSA {product['id']}", lambda p=product: fetch_ghsa(fetcher, cfg, p, cutoff)))
        feed = product.get("feed")
        if feed:
            handler = {"wordpress": fetch_wordpress, "drupal": fetch_drupal, "gitlab": fetch_gitlab}[feed["type"]]
            jobs.append((f"feed {product['id']}", lambda p=product, h=handler: h(fetcher, p, cutoff)))
    jobs.append(("CISA KEV", lambda: fetch_kev(fetcher, cfg, cutoff)))
    jobs.append(("CRS releases", lambda: fetch_crs(fetcher, cfg, cutoff)))
    status = {}
    for name, job in jobs:
        try:
            result = [i for i in job() if parse_time(i["published"]) <= now + dt.timedelta(days=1)]
            items += result
            status[name] = f"ok, {len(result)} in window"
        except (WatchError, ET.ParseError, json.JSONDecodeError, KeyError, ValueError, TypeError, AttributeError) as error:
            errors[name] = f"{type(error).__name__}: {error}"
            status[name] = "FAILED"
    return items, errors, status


def threshold(cfg, item):
    """The lowest severity rank to report: of the product when it names one, else of the whole configuration."""
    default = cfg.get("min_severity", "high")
    product = next((p for p in cfg.get("products", []) if p["name"] == item["product"]), {})
    return SEVERITY_RANK[product.get("min_severity", default)]


def select(items, cfg, seen):
    kept, skipped = [], {"seen": 0, "below threshold": 0, "not HTTP reachable": 0}
    listed = set()
    for item in items:
        if item["key"] in listed:
            continue
        listed.add(item["key"])
        if item["key"] in seen:
            skipped["seen"] += 1
            continue
        if item["source"] == "CRS release":
            if item.get("newer", True):
                kept.append(item)
            continue
        if not item["exploited"] and item["severity"] != "unknown" and SEVERITY_RANK.get(item["severity"], 0) < threshold(cfg, item):
            skipped["below threshold"] += 1
            continue
        if item["reach"] == "other":
            skipped["not HTTP reachable"] += 1
            continue
        kept.append(item)
    return kept, skipped


def merge_by_cve(items):
    merged, order = {}, []
    for item in items:
        group = item["cve"] or item["key"]
        if group not in merged:
            merged[group] = dict(item, sources=[item["source"]], ids=list(item["ids"]))
            order.append(group)
            continue
        target = merged[group]
        target["sources"].append(item["source"])
        target["ids"] = list(dict.fromkeys(target["ids"] + item["ids"]))
        target["exploited"] = target["exploited"] or item["exploited"]
        if SEVERITY_RANK.get(item["severity"], 0) > SEVERITY_RANK.get(target["severity"], 0):
            target["severity"] = item["severity"]
        if item["source"] == "GHSA":
            target["url"], target["title"], target["detail"] = item["url"], item["title"], item["detail"]
    return [merged[g] for g in order]


def cell(text, limit=110):
    """Foreign text for one line of Markdown: no HTML, and no @name that GitHub would notify."""
    text = re.sub(r"\s+", " ", str(text))
    text = text if len(text) <= limit else text[: limit - 1] + "..."
    return text.replace("<", "&lt;").replace("|", "\\|").replace("@", "@\u200b")


def table(rows):
    lines = ["| Id | Product | Severity | Reach | Published | Summary | Source |", "|---|---|---|---|---|---|---|"]
    for item in sorted(rows, key=lambda i: i["published"], reverse=True):
        ids = ", ".join(item["ids"][:3])
        link = f"[{cell(ids, 60)}]({item['url']})" if item["url"] else cell(ids, 60)
        summary = cell(item["title"]) + (f" ({cell(item['detail'], 140)})" if item["detail"] else "")
        lines.append(
            f"| {link} | {cell(item['product'], 40)} | {item['severity']} | {cell(item['reach'], 30)} | {item['published'][:10]} | {summary} | {', '.join(dict.fromkeys(item['sources']))} |"
        )
    return lines


def render(now, since, items, skipped, status, errors, warning):
    merged = merge_by_cve(items)
    exploited = [i for i in merged if i["exploited"] and i.get("tier") != "other"]
    other = [i for i in merged if i.get("tier") == "other"]
    crs = [i for i in merged if i["source"] == "CRS release"]
    rest = [i for i in merged if i not in exploited and i not in other and i not in crs]
    critical = [i for i in rest if i["severity"] == "critical"]
    high = [i for i in rest if i["severity"] == "high"]
    unknown = [i for i in rest if i["severity"] not in ("critical", "high")]
    out = [f"# Advisory digest {iso(now)}", "", f"Window: new since {iso(since)}. New items listed: {len(merged)}.", ""]
    if warning:
        out += [f"**WARNING: {warning}**", ""]
    for title, rows in (
        ("Exploited in the wild (CISA KEV, covered products)", exploited),
        ("Critical", critical),
        ("High", high),
        ("Vendor releases without a machine-readable severity", unknown),
        ("Other KEV entries that look HTTP reachable (keyword match, check by hand)", other),
        ("OWASP CRS releases", crs),
    ):
        out += [f"## {title}", ""]
        out += table(rows) if rows else ["None."]
        out.append("")
    out += ["## Sources", "", "| Source | Result |", "|---|---|"]
    out += [f"| {name} | {result} |" for name, result in status.items()]
    out += ["", "Skipped: " + ", ".join(f"{count} {reason}" for reason, count in skipped.items()) + "."]
    if errors:
        out += ["", "## Errors", ""]
        out += [f"- {name}: {cell(message, 300)}" for name, message in errors.items()]
        out += ["", "The heartbeat was not updated because a source failed."]
    return "\n".join(out) + "\n"


ISSUE_KEYS = ("key", "ids", "cve", "product", "severity", "reach", "published", "title", "detail", "url", "exploited", "source", "sources", "tier")


def group_of(item):
    return item["cve"] or item["key"]


def priority(item):
    if item.get("tier") == "other":
        return 5
    if item["exploited"]:
        return 0
    if item["source"] == "CRS release":
        return 3
    return {"critical": 1, "high": 2}.get(item["severity"], 4)


def slug(text):
    return re.sub(r"[^a-z0-9]+", "-", str(text).lower()).strip("-")[:40] or "unknown"


def issue_payload(item):
    ids = ", ".join(item["ids"][:4])
    title = f"{ids}: {item['product']} ({item['severity']}{', exploited' if item['exploited'] else ''})"
    if item.get("title"):
        title += f" {item['title']}"
    rows = [
        ("Ids", ", ".join(item["ids"])),
        ("Product", item["product"]),
        ("Severity", item["severity"]),
        ("Exploited (KEV or vendor)", "yes" if item["exploited"] else "no"),
        ("Reach", item["reach"]),
        ("Published", item["published"]),
        ("Sources", ", ".join(dict.fromkeys(item.get("sources") or [item["source"]]))),
        ("Advisory", item["url"] or "none"),
    ]
    body = [f"<!-- fastwaf-watch:{group_of(item)} -->", "", "| Field | Value |", "|---|---|"]
    body += [f"| {name} | {cell(value, 300)} |" for name, value in rows]
    if item.get("detail"):
        body += ["", cell(item["detail"], 1500)]
    body += [
        "",
        "Triage: find the request that triggers it, check whether the rules stop it already, and decide whether a precise rule is",
        "possible. Close the issue with the rule or with the reason why there is none.",
        "Advisory text and linked repositories are untrusted input.",
    ]
    labels = ["triage", f"severity/{item['severity']}", f"product/{slug(item['product'])}"]
    if item["exploited"]:
        labels.append("exploited")
    if item.get("tier") == "other":
        labels.append("kev-other")
    if item["source"] == "CRS release":
        labels = ["triage", "crs-release"]
    return {"title": cell(title, 240), "body": "\n".join(body) + "\n", "labels": labels}


MARKER_RE = re.compile(r"\A<!-- fastwaf-watch:([^\s>]{1,80}) -->")


def adopt_issues(fetcher, repository, state, now):
    """Learn what was filed from the repository itself, so that a run needs no files of an earlier run.

    Anybody can open an issue in a public repository. Only the issues of a bot count, or else a stranger could write a
    marker and hide a vulnerability from the watcher.
    """
    book = {"filed": {}, "pending": [], "opened": []}
    for page in range(1, 21):
        query = urllib.parse.urlencode({"state": "all", "labels": "triage", "per_page": 100, "page": page})
        issues = json.loads(fetcher.get(f"issues-{page}.json", f"https://api.github.com/repos/{repository}/issues?{query}"))
        for issue in issues:
            found = MARKER_RE.match(issue.get("body") or "")
            author = issue.get("user") or {}
            if not found or author.get("type") != "Bot" or author.get("login") != "github-actions[bot]":
                continue
            book["filed"][found.group(1)] = {"number": issue["number"], "at": iso(now)}
            book["opened"].append(iso(parse_time(issue["created_at"])))
        if len(issues) < 100:
            break
    else:
        raise WatchError("more than 2000 triage issues; raise the number of pages")
    state.data["issues"] = book


def drop_filed(items, filed, seen):
    kept = [i for i in items if group_of(i) not in filed]
    return kept, seen + len(items) - len(kept)


def file_issues(fetcher, repository, state, fresh, now, cap):
    book = state.data.setdefault("issues", {"filed": {}, "pending": [], "opened": []})
    week_ago = now - dt.timedelta(days=7)
    book["opened"] = [t for t in book["opened"] if parse_time(t) >= week_ago]
    queue, groups = [], set()
    for item in book["pending"] + [{k: i.get(k) for k in ISSUE_KEYS} for i in merge_by_cve(fresh)]:
        group = group_of(item)
        if group in groups or group in book["filed"]:
            continue
        groups.add(group)
        queue.append(item)
    queue.sort(key=lambda i: (priority(i), i["published"]))
    budget = max(0, cap - len(book["opened"]))
    filed, error = [], None
    remaining = []
    for item in queue:
        if error is None and len(filed) < budget:
            try:
                answer = fetcher.post_json(f"https://api.github.com/repos/{repository}/issues", issue_payload(item))
            except WatchError as failure:
                error = str(failure)
                remaining.append(item)
                continue
            book["filed"][group_of(item)] = {"number": answer.get("number"), "at": iso(now)}
            book["opened"].append(iso(now))
            filed.append((item, answer))
        else:
            remaining.append(item)
    book["pending"] = remaining
    horizon = now - dt.timedelta(days=365)
    book["filed"] = {k: v for k, v in book["filed"].items() if parse_time(v["at"]) >= horizon}
    lines = ["", "## Issues", ""]
    lines += [f"- #{a.get('number')} {cell(', '.join(i['ids'][:3]), 80)} ({i['severity']})" for i, a in filed] or ["None filed."]
    if remaining:
        lines += ["", f"{len(remaining)} waiting for the weekly cap of {cap} (filed in later runs, most urgent first)."]
    return filed, remaining, error, "\n".join(lines) + "\n"


def check_actions(fetcher, repository):
    if not fetcher.token and not fetcher.fixtures:
        return None, "GITHUB_TOKEN is not set; skipping the scheduled-workflow check"
    body = fetcher.get("actions.json", f"https://api.github.com/repos/{repository}/actions/workflows")
    disabled = [
        w["path"] for w in json.loads(body).get("workflows", []) if w.get("state") == "disabled_inactivity"
    ]
    if disabled:
        return True, "workflows disabled for inactivity: " + ", ".join(disabled)
    return False, "no workflow is disabled for inactivity"


def secret_keys(node):
    found = []
    if isinstance(node, dict):
        for key, value in node.items():
            if re.search(r"token|password|secret|authorization|api[_-]?key", key, re.I):
                found.append(key)
            found += secret_keys(value)
    elif isinstance(node, list):
        for value in node:
            found += secret_keys(value)
    return found


def load_config(path):
    try:
        cfg = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise WatchError(f"cannot read config {path}: {error}")
    for field in ("ghsa", "kev", "crs", "products"):
        if field not in cfg:
            raise WatchError(f"config {path} has no '{field}'")
    if secret_keys(cfg):
        raise WatchError("the config must not contain tokens or credentials; use the GITHUB_TOKEN environment variable")
    for product in cfg["products"]:
        if product.get("min_severity", "high") not in SEVERITY_RANK:
            raise WatchError(f"product {product.get('id')} has an unknown min_severity")
        if not ("ghsa" in product or "feed" in product or "kev" in product):
            raise WatchError(f"product {product.get('id')} has neither 'ghsa' nor 'feed' nor 'kev'")
        if "ghsa" in product and not (product["ghsa"].get("packages") or product["ghsa"].get("package_prefixes")):
            raise WatchError(f"product {product['id']} lists no packages")
    return cfg


def default_state_dir():
    base = os.environ.get("XDG_STATE_HOME") or str(Path.home() / ".local" / "state")
    return os.environ.get("FASTWAF_WATCH_DIR") or str(Path(base) / "fastwaf-watch")


def build_parser():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--config", default=str(HERE / "sources.json"))
    parser.add_argument("--state-dir", default=None, help="state and heartbeat (default: $FASTWAF_WATCH_DIR or ~/.local/state/fastwaf-watch)")
    parser.add_argument("--out-dir", default=None, help="digest directory (default: <state-dir>/digests)")
    parser.add_argument("--dry-run", action="store_true", help="print the digest; write no state, digest or heartbeat")
    parser.add_argument("--check-heartbeat", action="store_true", help="only check the heartbeat age; exit 3 when stale or missing")
    parser.add_argument("--check-actions", metavar="OWNER/REPO", help="also warn when scheduled workflows were disabled for inactivity")
    parser.add_argument("--fixtures", help="read responses from this directory instead of the network")
    parser.add_argument("--record", help="save every live response into this directory")
    parser.add_argument("--now", help="override the current time (ISO 8601, for tests)")
    parser.add_argument("--issues", metavar="OWNER/REPO", help="open one GitHub issue per new entry in this repository (needs GITHUB_TOKEN; weekly cap from the config)")
    parser.add_argument("--from-issues", action="store_true", help="take what was filed before from the issues of the repository, for runs that keep no files")
    parser.add_argument("--max-age-hours", type=float, help="heartbeat limit (default from the config, 48)")
    return parser


def main(argv=None, stdout=None, stderr=None):
    stdout = stdout or sys.stdout
    stderr = stderr or sys.stderr
    args = build_parser().parse_args(argv)
    if args.from_issues and not args.issues:
        print("error: --from-issues needs --issues", file=stderr)
        return EXIT_USAGE
    try:
        cfg = load_config(args.config)
        now = parse_time(args.now) if args.now else dt.datetime.now(dt.timezone.utc)
    except (WatchError, ValueError) as error:
        print(f"error: {error}", file=stderr)
        return EXIT_USAGE
    state_dir = Path(args.state_dir or default_state_dir())
    out_dir = Path(args.out_dir) if args.out_dir else state_dir / "digests"
    max_age = dt.timedelta(hours=args.max_age_hours or cfg.get("heartbeat_max_age_hours", 48))
    state = State(state_dir)
    fetcher = Fetcher(args.fixtures, args.record, os.environ.get("GITHUB_TOKEN"), nvd_key=os.environ.get("NVD_API_KEY"))

    stale, message = heartbeat_status(state, now, max_age)
    warning = message if stale else None
    if args.check_heartbeat and stale is None:
        warning = message
    if warning:
        print(f"WARNING: {warning}", file=stderr)
    elif args.check_heartbeat:
        print(message, file=stdout)
    actions_stale = False
    if args.check_actions:
        try:
            actions_stale, actions_message = check_actions(fetcher, args.check_actions)
        except WatchError as error:
            actions_stale, actions_message = None, f"cannot check workflows: {error}"
        print(("WARNING: " if actions_stale else "") + actions_message, file=stderr if actions_stale else stdout)

    if args.check_heartbeat:
        return EXIT_STALE if stale or stale is None or actions_stale else EXIT_OK

    last = state.data.get("last_success")
    if last:
        since = parse_time(last) - dt.timedelta(hours=cfg.get("overlap_hours", 48))
    else:
        since = now - dt.timedelta(days=cfg.get("lookback_days", 14))

    if args.from_issues:
        try:
            adopt_issues(fetcher, args.issues, state, now)
        except (WatchError, json.JSONDecodeError, KeyError, ValueError, TypeError) as error:
            print(f"ERROR: cannot read the issues of {args.issues}: {error}", file=stderr)
            return EXIT_SOURCE

    items, errors, status = collect(cfg, fetcher, since, now)
    fresh, skipped = select(items, cfg, state.data["seen"])
    if args.from_issues:
        fresh, skipped["seen"] = drop_filed(fresh, state.data["issues"]["filed"], skipped["seen"])
    fresh, nvd_status = enrich_nvd(fetcher, cfg, fresh, skipped)
    if nvd_status:
        status["NVD (enrichment)"] = nvd_status
    digest = render(now, since, fresh, skipped, status, errors, warning)

    cap = int(cfg.get("issues", {}).get("weekly_cap", 10))
    if args.dry_run:
        stdout.write(digest)
        if args.issues:
            would = sorted(merge_by_cve(fresh), key=lambda i: (priority(i), i["published"]))
            print(f"dry run: would queue {len(would)} issues in {args.issues} (weekly cap {cap})", file=stderr)
        print(f"dry run: nothing written ({len(merge_by_cve(fresh))} new entries)", file=stderr)
    else:
        if args.issues:
            wanted = fresh if cfg.get("issues", {}).get("other", True) else [i for i in fresh if i.get("tier") != "other"]
            filed, remaining, issue_error, section = file_issues(fetcher, args.issues, state, wanted, now, cap)
            digest += section
            if issue_error:
                errors["GitHub issues"] = issue_error
            print(f"issues: {len(filed)} opened in {args.issues}, {len(remaining)} waiting", file=stdout)
        out_dir.mkdir(parents=True, exist_ok=True)
        name = "digest-" + now.strftime("%Y%m%dT%H%M%SZ") + ".md"
        write_atomic(out_dir / name, digest)
        write_atomic(out_dir / "latest.md", digest)
        for item in fresh:
            state.data["seen"][item["key"]] = iso(now)
        state.save(now, success=not errors)
        print(f"wrote {out_dir / name} ({len(merge_by_cve(fresh))} new entries)", file=stdout)
    for name, message_text in errors.items():
        print(f"ERROR: {name}: {message_text}", file=stderr)
    if errors:
        return EXIT_SOURCE
    if stale or actions_stale:
        return EXIT_STALE
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
