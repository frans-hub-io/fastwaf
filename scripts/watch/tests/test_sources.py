import datetime as dt
import io
import json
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
        self.assertEqual(
            [p["id"] for p in cfg["products"]], ["strapi", "spring", "nextjs", "wordpress", "drupal", "gitlab"]
        )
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


if __name__ == "__main__":
    unittest.main()
