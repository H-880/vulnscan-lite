import unittest
from app.api import create_app, Config
from scanner import scan_observation
from scanner.fixtures import stamp
from scanner.configgen import build_config
from starter.core import load_fixture


def report(url="http://demo.example.test", **obs):
    o = {"url": url, "status": 200, "headers": {"Server": "X/1.0"}, "tls": None}; o.update(obs)
    return scan_observation(o)


class ConfigGen(unittest.TestCase):
    def test_nginx_for_weak_http_site(self):
        c = build_config(report(), "nginx")
        for want in ("add_header Content-Security-Policy", "add_header X-Frame-Options", "server_tokens off;", "return 301 https://$host$request_uri", "demo.example.test"):
            self.assertIn(want, c)

    def test_apache_for_weak_http_site(self):
        c = build_config(report(), "apache")
        for want in ("Header always set Content-Security-Policy", "ServerTokens Prod", "RewriteRule"):
            self.assertIn(want, c)
        self.assertNotIn("add_header", c)

    def test_passing_and_unknown_checks_not_included(self):
        good = scan_observation(stamp(load_fixture("fixtures/http_observations.json")[0]))
        self.assertIn("Nothing to fix", build_config(good, "nginx"))
        timeout = scan_observation(load_fixture("fixtures/http_observations.json")[2])
        self.assertIn("Nothing to fix", build_config(timeout, "apache"))   # unknown is never turned into a "fix"

    def test_bad_server_and_hostile_host(self):
        with self.assertRaises(ValueError):
            build_config(report(), "iis")
        r = report(); r["target"]["host"] = "x; rm -rf /"
        self.assertNotIn("rm -rf", build_config(r, "nginx"))


class Api(unittest.TestCase):
    def setUp(self):
        self.app = create_app(Config(scan_limit=100)); self.c = self.app.test_client()

    def user(self, n):
        return {"Authorization": "Bearer " + self.c.post("/api/register", json={"username": n, "password": "correct horse"}).json["token"]}

    def test_endpoint_owner_only_and_validation(self):
        a, b = self.user("cfga"), self.user("cfgb")
        sid = self.c.post("/api/scan", json={"url": "http://demo.example.test"}, headers=a).json["id"]; self.app.runner.wait_idle()
        r = self.c.get(f"/api/scan/{sid}/config?server=nginx", headers=a)
        self.assertEqual(r.status_code, 200); self.assertIn("server_tokens off;", r.json["config"])
        self.assertIn("Header always set", self.c.get(f"/api/scan/{sid}/config?server=apache", headers=a).json["config"])
        self.assertEqual(self.c.get(f"/api/scan/{sid}/config?server=iis", headers=a).status_code, 400)
        self.assertEqual(self.c.get(f"/api/scan/{sid}/config", headers=b).status_code, 404)
        self.assertEqual(self.c.get(f"/api/scan/{sid}/config").status_code, 401)


if __name__ == "__main__":
    unittest.main()
