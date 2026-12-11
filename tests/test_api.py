import unittest
from app.api import create_app, Config
from app.jobs import JobRunner, ScanFailure
from app.store import Store, InvalidTransition
from app.ratelimit import RateLimiter


class Api(unittest.TestCase):
    def setUp(self):
        self.app = create_app(Config(scan_limit=100))
        self.c = self.app.test_client()

    def user(self, name):
        t = self.c.post("/api/register", json={"username": name, "password": "correct horse"}).json["token"]
        return {"Authorization": "Bearer " + t}

    def scan(self, h, url):
        r = self.c.post("/api/scan", json={"url": url}, headers=h)
        self.app.runner.wait_idle()
        return r

    def test_end_to_end_and_states(self):
        h = self.user("alice")
        r = self.scan(h, "https://secure.example.test")
        self.assertEqual((r.status_code, r.json["state"]), (202, "queued"))
        sid = r.json["id"]
        self.assertEqual(self.c.get(f"/api/scan/{sid}/status", headers=h).json["state"], "completed")
        rep = self.c.get(f"/api/scan/{sid}", headers=h).json["report"]
        self.assertEqual((rep["score"], rep["grade"]), (100, "A+"))
        pdf = self.c.get(f"/api/scan/{sid}/pdf", headers=h)
        self.assertEqual((pdf.status_code, pdf.data[:5]), (200, b"%PDF-"))
        hist = self.c.get("/api/history", headers=h).json["scans"]
        self.assertEqual((len(hist), hist[0]["score"]), (1, 100))

    def test_timeout_fixture_completes_with_unknown(self):
        h = self.user("bob")
        sid = self.scan(h, "https://unknown.example.test").json["id"]
        rep = self.c.get(f"/api/scan/{sid}", headers=h).json["report"]
        self.assertEqual((rep["score"], rep["grade"], rep["counts"]["pass"]), (None, "N/A", 0))

    def test_unknown_target_fails_cleanly(self):
        h = self.user("carol")
        sid = self.scan(h, "https://nothing.example.test").json["id"]
        st = self.c.get(f"/api/scan/{sid}/status", headers=h).json
        self.assertEqual(st["state"], "failed")
        self.assertIn("disabled", st["error"])
        self.assertEqual(self.c.get(f"/api/scan/{sid}", headers=h).status_code, 409)

    def test_ssrf_urls_rejected_at_api(self):
        h = self.user("dave")
        for u in ("http://127.0.0.1", "http://169.254.169.254", "file:///etc/passwd", "http://10.0.0.1", "ftp://a.test"):
            self.assertEqual(self.c.post("/api/scan", json={"url": u}, headers=h).status_code, 400, u)
        self.assertEqual(self.c.get("/api/history", headers=h).json["scans"], [])  # nothing queued

    def test_ownership_isolation(self):
        a, b = self.user("erin"), self.user("frank")
        sid = self.scan(a, "https://secure.example.test").json["id"]
        for path in (f"/api/scan/{sid}", f"/api/scan/{sid}/status", f"/api/scan/{sid}/pdf"):
            self.assertEqual(self.c.get(path, headers=b).status_code, 404, path)
        self.assertEqual(self.c.delete(f"/api/scan/{sid}", headers=b).status_code, 404)
        self.assertEqual(self.c.get("/api/history", headers=b).json["scans"], [])
        self.assertEqual(self.c.delete(f"/api/scan/{sid}", headers=a).status_code, 204)
        self.assertEqual(self.c.get(f"/api/scan/{sid}", headers=a).status_code, 404)

    def test_auth_required_and_validation(self):
        self.assertEqual(self.c.post("/api/scan", json={"url": "https://secure.example.test"}).status_code, 401)
        self.assertEqual(self.c.get("/api/history", headers={"Authorization": "Bearer " + "x" * 30}).status_code, 401)
        self.assertEqual(self.c.post("/api/register", json={"username": "a", "password": "short"}).status_code, 400)
        self.user("gina")
        self.assertEqual(self.c.post("/api/register", json={"username": "GINA", "password": "correct horse"}).status_code, 409)
        self.assertEqual(self.c.post("/api/login", json={"username": "gina", "password": "wrong password"}).status_code, 401)
        self.assertEqual(self.c.post("/api/login", json={"username": "gina", "password": "correct horse"}).status_code, 200)

    def test_oversized_body_rejected_and_security_headers(self):
        h = self.user("hank")
        r = self.c.post("/api/scan", data=b"{" + b"a" * 20000, headers={**h, "Content-Type": "application/json"})
        self.assertEqual(r.status_code, 413)
        self.assertEqual(r.headers["X-Content-Type-Options"], "nosniff")

    def test_token_not_stored_in_clear(self):
        t = self.c.post("/api/register", json={"username": "ivy", "password": "correct horse"}).json["token"]
        rows = self.app.store._all("SELECT token_hash FROM tokens")
        self.assertTrue(all(t != r[0] for r in rows))


class RateLimit(unittest.TestCase):
    def test_scan_rate_limit(self):
        app = create_app(Config(scan_limit=2))
        c = app.test_client()
        h = {"Authorization": "Bearer " + c.post("/api/register", json={"username": "rl1", "password": "correct horse"}).json["token"]}
        codes = [c.post("/api/scan", json={"url": "https://secure.example.test"}, headers=h).status_code for _ in range(3)]
        self.assertEqual(codes, [202, 202, 429])

    def test_window_slides(self):
        t = [0.0]
        rl = RateLimiter(1, 10, clock=lambda: t[0])
        self.assertTrue(rl.allow("k")); self.assertFalse(rl.allow("k"))
        t[0] = 11
        self.assertTrue(rl.allow("k"))


class StateMachine(unittest.TestCase):
    def test_illegal_transitions(self):
        s = Store()
        uid = s.create_user("u1", "pw-long-enough")
        sid = s.create_scan(uid, "https://a.test/")
        for old, new in (("queued", "completed"), ("running", "queued_bogus"), ("completed", "running")):
            with self.assertRaises(InvalidTransition):
                s.transition(sid, old, new)
        s.transition(sid, "queued", "running")
        with self.assertRaises(InvalidTransition):
            s.transition(sid, "queued", "running")  # already running

    def test_retry_is_bounded_then_fails(self):
        s = Store()
        uid = s.create_user("u2", "pw-long-enough")
        sid = s.create_scan(uid, "https://a.test/")
        calls = []

        def boom(url):
            calls.append(1)
            raise RuntimeError("secret internal detail")
        r = JobRunner(s, boom, workers=1, max_attempts=2, retry_delay=0)
        r.start(); r.submit(sid); r.wait_idle()
        row = s.get_scan_internal(sid)
        self.assertEqual((row["state"], len(calls)), ("failed", 2))
        self.assertNotIn("secret", row["error"])  # internals not leaked to users

    def test_stale_running_recovered(self):
        s = Store()
        uid = s.create_user("u3", "pw-long-enough")
        sid = s.create_scan(uid, "https://a.test/")
        s.transition(sid, "queued", "running")
        self.assertEqual(s.fail_stale_running(), 1)
        self.assertEqual(s.get_scan_internal(sid)["state"], "failed")


if __name__ == "__main__":
    unittest.main()
