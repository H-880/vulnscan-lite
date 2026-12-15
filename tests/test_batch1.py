import unittest
from app.api import create_app, Config
from app.compare import compare
from app.store import Store


def rep(score, **st):
    ids = ["hdr.csp", "hdr.xfo", "hdr.hsts"]
    return {"score": score, "scoring_scheme": "teaching-v1", "processed_at": "2026-12-01T00:00:00Z",
            "findings": [{"check_id": c, "status": st.get(c, "pass")} for c in ids]}


class Compare(unittest.TestCase):
    def test_fixed_and_new_and_delta(self):
        r = compare(rep(40, **{"hdr.csp": "fail", "hdr.xfo": "fail"}), rep(60, **{"hdr.xfo": "fail", "hdr.hsts": "fail"}))
        self.assertEqual((r["score_delta"], r["fixed"], r["new_issues"], r["still_failing"]), (20, ["hdr.csp"], ["hdr.hsts"], ["hdr.xfo"]))

    def test_no_delta_when_schemes_differ_or_score_missing(self):
        old = rep(40); old["scoring_scheme"] = "teaching-v0"
        self.assertIsNone(compare(old, rep(60))["score_delta"])
        self.assertIsNone(compare(rep(None), rep(60))["score_delta"])


class Api(unittest.TestCase):
    def setUp(self):
        self.app = create_app(Config(scan_limit=100)); self.c = self.app.test_client()

    def user(self, n):
        t = self.c.post("/api/register", json={"username": n, "password": "correct horse"}).json["token"]
        return {"Authorization": "Bearer " + t}

    def scan(self, h, url="https://secure.example.test"):
        sid = self.c.post("/api/scan", json={"url": url}, headers=h).json["id"]
        self.app.runner.wait_idle()
        return sid

    def test_first_scan_has_no_comparison_second_does(self):
        h = self.user("cmp1")
        a = self.scan(h); b = self.scan(h)
        self.assertIsNone(self.c.get(f"/api/scan/{a}", headers=h).json["comparison"])
        cmp_ = self.c.get(f"/api/scan/{b}", headers=h).json["comparison"]
        self.assertEqual((cmp_["score_delta"], cmp_["fixed"], cmp_["new_issues"]), (0, [], []))

    def test_comparison_never_crosses_users(self):
        a, b = self.user("cmpa"), self.user("cmpb")
        self.scan(a); sid = self.scan(b)
        self.assertIsNone(self.c.get(f"/api/scan/{sid}", headers=b).json["comparison"])

    def test_other_site_is_not_compared(self):
        h = self.user("cmp2"); self.scan(h); sid = self.scan(h, "http://demo.example.test")
        self.assertIsNone(self.c.get(f"/api/scan/{sid}", headers=h).json["comparison"])


class TokenExpiry(unittest.TestCase):
    def test_expired_token_refused_and_deleted(self):
        s = Store(token_ttl=3600); uid = s.create_user("exp1", "pw-long-enough"); tok = s.issue_token(uid)
        self.assertEqual(s.user_for_token(tok), uid)
        s._run("UPDATE tokens SET created_at='2020-01-01T00:00:00Z'")
        self.assertIsNone(s.user_for_token(tok))
        self.assertEqual(s._one("SELECT COUNT(*) c FROM tokens")["c"], 0)

    def test_api_returns_401_after_expiry(self):
        app = create_app(Config()); c = app.test_client()
        t = c.post("/api/register", json={"username": "exp2", "password": "correct horse"}).json["token"]
        h = {"Authorization": "Bearer " + t}
        self.assertEqual(c.get("/api/history", headers=h).status_code, 200)
        app.store._run("UPDATE tokens SET created_at='2020-01-01T00:00:00Z'")
        self.assertEqual(c.get("/api/history", headers=h).status_code, 401)


if __name__ == "__main__":
    unittest.main()
