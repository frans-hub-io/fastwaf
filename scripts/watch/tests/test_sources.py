import datetime as dt
import io
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
WATCH = HERE.parent
sys.path.insert(0, str(WATCH))

import sources

FIXTURES = WATCH / "fixtures"
CONFIG = FIXTURES / "config.json"
NOW = "2026-12-13T06:00:00Z"


def run(args, state):
    out, err = io.StringIO(), io.StringIO()
    code = sources.main(
        ["--config", str(CONFIG), "--fixtures", str(FIXTURES), "--state-dir", str(state)] + args, stdout=out, stderr=err
    )
    return code, out.getvalue(), err.getvalue()


class DigestTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.state = Path(self.tmp.name) / "state"

    def tearDown(self):
        self.tmp.cleanup()

    def test_dry_run_filters_and_merges(self):
        code, out, err = run(["--dry-run", "--now", NOW], self.state)
        self.assertEqual(code, 0, err)
        self.assertIn("SA-CORE-2026-019, CVE-2026-136716", out)
        self.assertIn("Drupal feed, CISA KEV", out)
        self.assertIn("GHSA-rjg2-95x7-8qmx", out)
        self.assertIn("GHSA-673q-mjm6-r5xr", out)
        self.assertIn("CVE-2026-109113", out)
        self.assertIn("CVE-2026-119977", out)
        self.assertNotIn("CVE-2026-137112", out)
        self.assertNotIn("SA-CORE-2026-018", out)
        self.assertNotIn("GHSA-f3mh-rxg3-f5g2", out)
        self.assertIn("wordpress-7-1-5-release", out)
        self.assertNotIn("v4.31.0", out)
        self.assertFalse(self.state.exists(), "a dry run must write nothing")

    def test_reach_filter_and_prefix_scan_without_duplicates(self):
        code, out, err = run(["--dry-run", "--now", "2024-04-30T00:00:00Z"], self.state)
        self.assertEqual(code, 0, err)
        self.assertIn("GHSA-2wrp-6fg6-hmc5", out)
        self.assertIn("GHSA-ccgv-vj62-xf9h", out)
        self.assertEqual(out.count("[GHSA-ccgv-vj62-xf9h"), 1)
        self.assertNotIn("GHSA-gc7p-j5xm-xxh2", out)
        self.assertIn("not HTTP reachable", out)

    def test_second_run_lists_nothing_new_and_writes_heartbeat(self):
        code, out, err = run(["--now", NOW], self.state)
        self.assertEqual(code, 0, err)
        self.assertTrue((self.state / "heartbeat").is_file())
        self.assertTrue((self.state / "digests" / "latest.md").is_file())
        self.assertEqual((self.state / "heartbeat").read_text().strip(), NOW)
        later = "2026-12-14T06:00:00Z"
        code, out, err = run(["--now", later], self.state)
        self.assertEqual(code, 0, err)
        latest = (self.state / "digests" / "latest.md").read_text()
        self.assertIn("New items listed: 0", latest)
        self.assertNotIn("GHSA-rjg2-95x7-8qmx", latest)

    def test_state_and_digest_hold_no_secrets(self):
        run(["--now", NOW], self.state)
        for path in self.state.rglob("*"):
            if path.is_file():
                self.assertNotIn("Bearer", path.read_text())


class HeartbeatTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.state = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def beat(self, when):
        (self.state / "heartbeat").write_text(when + "\n")

    def test_fresh_heartbeat_passes(self):
        self.beat("2026-12-12T06:00:00Z")
        code, out, err = run(["--check-heartbeat", "--now", NOW], self.state)
        self.assertEqual(code, 0)
        self.assertEqual(err, "")

    def test_stale_heartbeat_warns_and_fails(self):
        self.beat("2026-12-10T05:00:00Z")
        code, out, err = run(["--check-heartbeat", "--now", NOW], self.state)
        self.assertEqual(code, 3)
        self.assertIn("WARNING", err)
        self.assertIn("3.0 days old", err)

    def test_missing_heartbeat_fails_the_check(self):
        code, out, err = run(["--check-heartbeat", "--now", NOW], self.state)
        self.assertEqual(code, 3)
        self.assertIn("never completed", err)

    def test_run_after_a_gap_still_catches_up_but_exits_3(self):
        self.beat("2026-12-01T06:00:00Z")
        code, out, err = run(["--now", NOW], self.state)
        self.assertEqual(code, 3)
        self.assertIn("WARNING", err)
        code, out, err = run(["--now", "2026-12-13T07:00:00Z"], self.state)
        self.assertEqual(code, 0)

    def test_a_failing_source_keeps_the_old_heartbeat(self):
        self.beat("2026-12-12T06:00:00Z")
        broken = Path(self.tmp.name) / "fx"
        broken.mkdir()
        for item in FIXTURES.iterdir():
            if item.name != "kev.json":
                (broken / item.name).write_bytes(item.read_bytes())
        out, err = io.StringIO(), io.StringIO()
        code = sources.main(
            ["--config", str(CONFIG), "--fixtures", str(broken), "--state-dir", str(self.state), "--now", NOW],
            stdout=out,
            stderr=err,
        )
        self.assertEqual(code, 1)
        self.assertEqual((self.state / "heartbeat").read_text().strip(), "2026-12-12T06:00:00Z")
        self.assertIn("FAILED", (self.state / "digests" / "latest.md").read_text())


class ConfigTest(unittest.TestCase):
    def test_shipped_config_is_valid_and_covers_the_tier_one_products(self):
        cfg = sources.load_config(WATCH / "sources.json")
        ids = [p["id"] for p in cfg["products"]]
        self.assertEqual(ids[:6], ["strapi", "spring", "nextjs", "wordpress", "drupal", "gitlab"])
        self.assertEqual(len(ids), len(set(ids)))
        names = [p["name"] for p in cfg["products"]]
        self.assertEqual(len(names), len(set(names)))
        self.assertEqual(sources.secret_keys(cfg), [])

    def test_a_token_in_the_config_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "c.json"
            cfg = json.loads((WATCH / "sources.json").read_text())
            cfg["ghsa"]["token"] = "x"
            path.write_text(json.dumps(cfg))
            with self.assertRaises(sources.WatchError):
                sources.load_config(path)

    def test_parse_time_accepts_z_and_offsets(self):
        self.assertEqual(sources.parse_time("2026-12-13T06:00:00Z"), dt.datetime(2026, 12, 13, 6, tzinfo=dt.timezone.utc))
        self.assertEqual(sources.parse_time("2026-12-13T08:00:00+02:00"), dt.datetime(2026, 12, 13, 6, tzinfo=dt.timezone.utc))


class FakeFetcher:
    def __init__(self, fail_after=None):
        self.posted = []
        self.fail_after = fail_after

    def post_json(self, url, payload):
        if self.fail_after is not None and len(self.posted) >= self.fail_after:
            raise sources.WatchError("HTTP 502 for " + url)
        self.posted.append((url, payload))
        return {"number": len(self.posted)}


def entry(key, severity="high", exploited=False, published="2026-12-10T00:00:00Z", tier=None):
    return {
        "key": key, "ids": [key], "cve": None, "product": "Strapi", "severity": severity, "reach": "network",
        "published": published, "title": "t", "detail": "", "url": "https://example.com/" + key,
        "exploited": exploited, "source": "GHSA", "tier": tier,
    }


def bot_issue(number, group):
    return {
        "number": number, "created_at": "2026-12-12T06:00:00Z", "user": {"login": "github-actions[bot]", "type": "Bot"},
        "body": f"<!-- fastwaf-watch:{group} -->\n\ntext",
    }


class Pages:
    def __init__(self, pages):
        self.pages = pages

    def get(self, key, url):
        return self.pages.pop(0)


class IssueTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.state = sources.State(Path(self.tmp.name))
        self.now = sources.parse_time(NOW)

    def tearDown(self):
        self.tmp.cleanup()

    def test_cap_orders_by_urgency_and_keeps_the_rest_pending(self):
        fresh = [entry("A"), entry("B", "critical"), entry("C", exploited=True), entry("D", tier="other")]
        fetcher = FakeFetcher()
        filed, remaining, error, section = sources.file_issues(fetcher, "o/r", self.state, fresh, self.now, 2)
        self.assertIsNone(error)
        self.assertEqual([i["key"] for i, _ in filed], ["C", "B"])
        self.assertEqual([i["key"] for i in remaining], ["A", "D"])
        self.assertIn("2 waiting for the weekly cap of 2", section)
        self.assertTrue(fetcher.posted[0][0].endswith("/repos/o/r/issues"))
        self.assertIn("exploited", fetcher.posted[0][1]["labels"])
        self.assertIn("<!-- fastwaf-watch:C -->", fetcher.posted[0][1]["body"])

    def test_cap_counts_the_last_seven_days_and_pending_items_are_filed_later(self):
        fetcher = FakeFetcher()
        sources.file_issues(fetcher, "o/r", self.state, [entry("A"), entry("B"), entry("C")], self.now, 2)
        filed, remaining, _, _ = sources.file_issues(fetcher, "o/r", self.state, [], self.now + dt.timedelta(days=1), 2)
        self.assertEqual(filed, [])
        self.assertEqual(len(remaining), 1)
        filed, remaining, _, _ = sources.file_issues(fetcher, "o/r", self.state, [entry("A")], self.now + dt.timedelta(days=8), 2)
        self.assertEqual([i["key"] for i, _ in filed], ["C"])
        self.assertEqual(remaining, [])
        self.assertEqual(len(fetcher.posted), 3)

    def test_a_failed_post_keeps_the_item_pending(self):
        fetcher = FakeFetcher(fail_after=1)
        filed, remaining, error, _ = sources.file_issues(fetcher, "o/r", self.state, [entry("A", "critical"), entry("B")], self.now, 10)
        self.assertEqual(len(filed), 1)
        self.assertEqual([i["key"] for i in remaining], ["B"])
        self.assertIn("502", error)

    def test_run_with_issues_writes_the_section_and_state(self):
        code, out, err = run(["--now", NOW, "--issues", "o/r"], Path(self.tmp.name) / "s2")
        self.assertEqual(code, 0, err)
        self.assertIn("opened in o/r", out)
        latest = (Path(self.tmp.name) / "s2" / "digests" / "latest.md").read_text()
        self.assertIn("## Issues", latest)
        data = json.loads((Path(self.tmp.name) / "s2" / "state.json").read_text())
        self.assertTrue(data["issues"]["filed"])
        code, out, err = run(["--now", "2026-12-13T07:00:00Z", "--issues", "o/r"], Path(self.tmp.name) / "s2")
        self.assertIn("0 opened in o/r", out)


    def test_without_files_a_second_run_finds_its_issues_in_the_repository(self):
        directory = Path(self.tmp.name)
        fixtures = directory / "fixtures"
        shutil.copytree(FIXTURES, fixtures)
        (fixtures / "issues-1.json").write_text("[]")
        args = ["--fixtures", str(fixtures), "--now", NOW, "--issues", "o/r", "--from-issues"]
        code, out, err = run(args, directory / "first")
        self.assertEqual(code, 0, err)
        groups = list(json.loads((directory / "first" / "state.json").read_text())["issues"]["filed"])
        self.assertTrue(groups)
        (fixtures / "issues-1.json").write_text(json.dumps([bot_issue(n, g) for n, g in enumerate(groups, 1)]))
        code, out, err = run(args, directory / "second")
        self.assertEqual(code, 0, err)
        self.assertIn("issues: 0 opened in o/r", out)

    def test_the_marker_of_a_stranger_hides_nothing(self):
        stranger = dict(bot_issue(1, "CVE-2026-1"), user={"login": "somebody", "type": "User"})
        other_bot = dict(bot_issue(2, "CVE-2026-2"), user={"login": "other[bot]", "type": "Bot"})
        later = dict(bot_issue(3, "CVE-2026-3"), body="text <!-- fastwaf-watch:CVE-2026-3 -->")
        answer = json.dumps([stranger, other_bot, later, bot_issue(4, "CVE-2026-4")]).encode()
        sources.adopt_issues(Pages([answer]), "o/r", self.state, self.now)
        self.assertEqual(list(self.state.data["issues"]["filed"]), ["CVE-2026-4"])

    def test_every_page_of_issues_is_read(self):
        first = json.dumps([bot_issue(n, f"CVE-2026-{n}") for n in range(100)]).encode()
        sources.adopt_issues(Pages([first, json.dumps([bot_issue(100, "CVE-2026-100")]).encode()]), "o/r", self.state, self.now)
        self.assertEqual(len(self.state.data["issues"]["filed"]), 101)

    def test_an_unreadable_list_of_issues_opens_none(self):
        code, out, err = run(["--now", NOW, "--issues", "o/r", "--from-issues"], Path(self.tmp.name) / "s3")
        self.assertEqual(code, 1)
        self.assertIn("cannot read the issues", err)
        self.assertNotIn("opened", out)

    def test_from_issues_needs_a_repository(self):
        code, _, _ = run(["--now", NOW, "--from-issues"], Path(self.tmp.name) / "s4")
        self.assertEqual(code, 2)

    def test_advisory_text_mentions_nobody(self):
        payload = sources.issue_payload(dict(entry("A"), title="thanks @someone", detail="see @org/team <img src=x>"))
        self.assertNotIn("@someone", payload["title"] + payload["body"])
        self.assertNotIn("@org/team", payload["body"])
        self.assertNotIn("<img", payload["body"])


class ThresholdTest(unittest.TestCase):
    def test_a_product_can_report_critical_entries_only(self):
        cfg = {"min_severity": "high", "products": [{"name": "Strapi", "min_severity": "critical"}]}
        kept, skipped = sources.select([entry("A"), entry("B", "critical"), entry("C", exploited=True)], cfg, {})
        self.assertEqual([i["key"] for i in kept], ["B", "C"])
        self.assertEqual(skipped["below threshold"], 1)


class NvdTest(unittest.TestCase):
    def test_kev_entries_get_real_severity_and_vector_from_nvd(self):
        with tempfile.TemporaryDirectory() as tmp:
            code, out, err = run(["--dry-run", "--now", NOW], Path(tmp) / "s")
        self.assertEqual(code, 0, err)
        self.assertIn("| NVD (enrichment) | ok,", out)
        self.assertIn("network (NVD)", out)
        self.assertRegex(out, r"CVE-2026-61500\]\([^)]*\) \| Rejetto[^|]*\| critical")

    def test_an_nvd_failure_is_reported_but_does_not_fail_the_run(self):
        class Broken:
            fixtures = None
            nvd_key = None

            def get(self, key, url):
                raise sources.WatchError("HTTP 503 for " + url)

        cfg = {"nvd": {"url": "https://services.nvd.nist.gov/rest/json/cves/2.0", "delay_seconds": 0}}
        item = entry("kev:CVE-2026-1", "critical", exploited=True)
        item.update(cve="CVE-2026-1", source="CISA KEV")
        skipped = {"below threshold": 0, "not HTTP reachable": 0}
        kept, status = sources.enrich_nvd(Broken(), cfg, [item], skipped)
        self.assertEqual(kept, [item])
        self.assertTrue(status.startswith("FAILED"))

    def test_nvd_drops_unexploited_entries_below_the_threshold(self):
        body = json.dumps({"vulnerabilities": [{"cve": {"id": "CVE-2026-2", "metrics": {"cvssMetricV31": [
            {"type": "Primary", "cvssData": {"vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", "baseScore": 5.3, "baseSeverity": "MEDIUM"}}]}}}]}).encode()

        class One:
            fixtures = "x"
            nvd_key = None

            def get(self, key, url):
                return body

        item = entry("CVE-2026-2", "unknown")
        item.update(cve="CVE-2026-2", reach="unknown")
        skipped = {"below threshold": 0, "not HTTP reachable": 0}
        kept, status = sources.enrich_nvd(One(), {"nvd": {"url": "u"}}, [item], skipped)
        self.assertEqual(kept, [])
        self.assertEqual(skipped["below threshold"], 1)
        self.assertEqual(status, "ok, 1 enriched")


if __name__ == "__main__":
    unittest.main()
