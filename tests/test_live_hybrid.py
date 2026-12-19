"""Live mode for authorised hosts, with the recorded demo sites still available. No network: fetch() is replaced."""
import unittest
import uuid
from unittest import mock
from app.api import create_app, Config

LIVE_OBS = {"url": "https://mine.example.test/", "status": 200, "headers": {"Server": "nginx", "X-Frame-Options": "DENY"},
            "tls": {"verified": True, "expires_at": "2030-01-01T00:00:00Z", "protocol": "TLSv1.3", "cipher": "TLS_AES_256_GCM_SHA384", "bits": 256},
            "body": "<html></html>"}


def make(**kw):
    app = create_app(Config(scan_limit=100, live_enabled=True, allowed_hosts=frozenset({"mine.example.test"}), inline_jobs=True, **kw))
    c = app.test_client()
    h = {"Authorization": "Bearer " + c.post("/api/register", json={"username": "u" + uuid.uuid4().hex[:8], "password": "correct horse"}).json["token"]}
    return app, c, h


class LiveHybrid(unittest.TestCase):
    def test_authorised_host_is_fetched_live(self):
        app, c, h = make()
        with mock.patch("app.api.fetch", return_value=dict(LIVE_OBS)) as f:
            r = c.post("/api/scan", json={"url": "https://mine.example.test"}, headers=h)
            self.assertEqual(r.json["state"], "completed")
        f.assert_called_once()
        self.assertEqual(f.call_args.kwargs["allowed_hosts"], frozenset({"mine.example.test"}))
        rep = c.get(f"/api/scan/{r.json['id']}", headers=h).json["report"]
        self.assertEqual(rep["target"]["host"], "mine.example.test")
        self.assertEqual({x["check_id"]: x["status"] for x in rep["findings"]}["tls.verified"], "pass")

    def test_demo_sites_still_use_recorded_data_in_live_mode(self):
        app, c, h = make()
        with mock.patch("app.api.fetch") as f:
            r = c.post("/api/scan", json={"url": "https://secure.example.test"}, headers=h)
            self.assertEqual(r.json["state"], "completed")
        f.assert_not_called()
        self.assertEqual(c.get(f"/api/scan/{r.json['id']}", headers=h).json["report"]["grade"], "A+")

    def test_other_hosts_are_refused(self):
        app, c, h = make()
        with mock.patch("app.api.fetch") as f:
            r = c.post("/api/scan", json={"url": "https://not-mine.example.test"}, headers=h)
        self.assertEqual(r.status_code, 403)
        f.assert_not_called()
        self.assertEqual(c.get("/api/history", headers=h).json["scans"], [])

    def test_private_addresses_still_rejected_in_live_mode(self):
        app, c, h = make()
        for u in ("http://127.0.0.1", "http://169.254.169.254", "file:///etc/passwd"):
            self.assertEqual(c.post("/api/scan", json={"url": u}, headers=h).status_code, 400, u)

    def test_unreachable_authorised_host_reports_unknown_not_pass(self):
        app, c, h = make()
        with mock.patch("app.api.fetch", return_value={"url": "https://mine.example.test/", "fetch_error": "timeout"}):
            sid = c.post("/api/scan", json={"url": "https://mine.example.test"}, headers=h).json["id"]
        rep = c.get(f"/api/scan/{sid}", headers=h).json["report"]
        self.assertEqual((rep["grade"], rep["counts"]["pass"]), ("N/A", 0))

    def test_config_lists_demo_and_live_hosts(self):
        app, c, h = make()
        d = c.get("/api/config").json
        self.assertTrue(d["live_enabled"]); self.assertEqual(d["live_hosts"], ["mine.example.test"]); self.assertEqual(len(d["demo_targets"]), 3)

    def test_demo_mode_unchanged_when_live_is_off(self):
        app = create_app(Config(inline_jobs=True)); c = app.test_client()
        h = {"Authorization": "Bearer " + c.post("/api/register", json={"username": "demoonly", "password": "correct horse"}).json["token"]}
        r = c.post("/api/scan", json={"url": "https://mine.example.test"}, headers=h)
        self.assertEqual(r.json["state"], "failed")
        self.assertIn("disabled", c.get(f"/api/scan/{r.json['id']}/status", headers=h).json["error"])
        self.assertEqual(c.get("/api/config").json["live_hosts"], [])


if __name__ == "__main__":
    unittest.main()
