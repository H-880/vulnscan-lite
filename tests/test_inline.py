"""Scans run inside the request (production) and demo data that does not age."""
import unittest
import uuid
from datetime import datetime, timezone
from app.api import create_app, Config
from app.jobs import JobRunner
from app.store import Store
from scanner import scan_observation
from scanner.fixtures import stamp
from starter.core import load_fixture


def client(**kw):
    app = create_app(Config(scan_limit=100, **kw)); c = app.test_client()
    h = {"Authorization": "Bearer " + c.post("/api/register", json={"username": "u" + uuid.uuid4().hex[:8], "password": "correct horse"}).json["token"]}
    return app, c, h


class Inline(unittest.TestCase):
    def test_scan_completes_inside_the_request_without_threads(self):
        app, c, h = client(inline_jobs=True)
        self.assertFalse(app.runner._started)
        r = c.post("/api/scan", json={"url": "https://secure.example.test"}, headers=h)
        self.assertEqual((r.status_code, r.json["state"]), (202, "completed"))
        self.assertEqual(c.get(f"/api/scan/{r.json['id']}", headers=h).json["report"]["grade"], "A+")

    def test_inline_failure_is_reported_not_raised(self):
        app, c, h = client(inline_jobs=True)
        r = c.post("/api/scan", json={"url": "https://nothing.example.test"}, headers=h)
        self.assertEqual(r.json["state"], "failed")
        self.assertIn("disabled", c.get(f"/api/scan/{r.json['id']}/status", headers=h).json["error"])

    def test_inline_retry_is_bounded(self):
        s = Store(); uid = s.create_user("inl1", "pw-long-enough"); sid = s.create_scan(uid, "https://a.test/"); calls = []
        def boom(url): calls.append(1); raise RuntimeError("x")
        JobRunner(s, boom, workers=0, max_attempts=2, retry_delay=0, inline=True).submit(sid)
        self.assertEqual((s.get_scan_internal(sid)["state"], len(calls)), ("failed", 2))

    def test_production_entry_point_runs_scans_inline(self):
        import wsgi
        self.assertTrue(wsgi.cfg.inline_jobs)
        self.assertFalse(wsgi.app.runner._started)

    def test_background_queue_still_works_when_not_inline(self):
        app, c, h = client(inline_jobs=False)
        r = c.post("/api/scan", json={"url": "https://secure.example.test"}, headers=h); app.runner.wait_idle()
        self.assertEqual(c.get(f"/api/scan/{r.json['id']}/status", headers=h).json["state"], "completed")


class DemoDataDoesNotAge(unittest.TestCase):
    def test_recorded_site_is_judged_at_recording_time_not_today(self):
        h1 = stamp(load_fixture("fixtures/http_observations.json")[0])
        for year in (2026, 2028, 2035):          # the certificate "expires" 2027-01-01 but was valid when recorded
            r = scan_observation(h1, now=datetime(year, 12, 18, tzinfo=timezone.utc))
            self.assertEqual((r["grade"], r["score"]), ("A+", 100), year)

    def test_explicit_observed_at_is_kept(self):
        o = stamp({"url": "https://x.example.test", "observed_at": "2026-02-02T00:00:00Z"})
        self.assertEqual(o["observed_at"], "2026-02-02T00:00:00Z")

    def test_live_style_observation_without_timestamp_is_judged_now(self):
        o = {"url": "https://x.example.test", "status": 200, "headers": {}, "tls": {"verified": True, "expires_at": "2027-01-01T00:00:00Z"}}
        late = scan_observation(o, now=datetime(2027, 6, 1, tzinfo=timezone.utc))
        self.assertEqual([f["status"] for f in late["findings"] if f["check_id"] == "tls.expiry"], ["fail"])


if __name__ == "__main__":
    unittest.main()
