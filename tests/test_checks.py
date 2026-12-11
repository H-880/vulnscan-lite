import unittest
from datetime import datetime, timezone
from scanner import scan_observation
from scanner.scoring import compute, WEIGHTS
from starter.core import load_fixture, process_record

NOW = datetime(2026, 12, 11, tzinfo=timezone.utc)


def by_id(report):
    return {f["check_id"]: f for f in report["findings"]}


def obs(**kw):
    base = {"url": "https://x.example.test", "status": 200, "headers": {}, "tls": None}
    base.update(kw)
    return base


class Fixtures(unittest.TestCase):
    def setUp(self):
        self.r = {o["id"]: scan_observation(o, now=NOW) for o in load_fixture("fixtures/http_observations.json")}

    def test_h1_secure(self):
        f = by_id(self.r["h1"])
        for c in ("hdr.csp", "hdr.xfo", "hdr.hsts", "transport.https", "tls.verified", "tls.expiry", "banner.server"):
            self.assertEqual(f[c]["status"], "pass", c)
        self.assertEqual(f["tls.cipher"]["status"], "unknown")
        self.assertEqual((self.r["h1"]["score"], self.r["h1"]["grade"], self.r["h1"]["coverage"]), (100, "A+", 0.8))

    def test_h2_http_gets_no_tls_pass(self):
        f = by_id(self.r["h2"])
        self.assertEqual(f["transport.https"]["status"], "fail")
        self.assertEqual(f["tls.verified"]["status"], "fail")
        self.assertNotEqual(f["tls.expiry"]["status"], "pass")
        self.assertEqual(f["hdr.hsts"]["status"], "fail")
        self.assertEqual(f["banner.server"]["status"], "fail")
        self.assertIn("unverified hint", f["banner.server"]["evidence"])
        self.assertEqual(self.r["h2"]["score"], 0)

    def test_h3_timeout_is_unknown_not_pass(self):
        r = self.r["h3"]
        self.assertTrue(all(f["status"] == "unknown" for f in r["findings"]))
        self.assertEqual((r["score"], r["grade"], r["coverage"]), (None, "N/A", 0.0))

    def test_contract_shape_and_remediation(self):
        for r in self.r.values():
            for f in r["findings"]:
                self.assertEqual(set(f), {"check_id", "status", "evidence", "remediation"})
                self.assertIn(f["status"], ("pass", "fail", "unknown"))
                if f["status"] != "pass":
                    self.assertTrue(f["remediation"], f["check_id"])
            self.assertEqual(r["scoring_scheme"], "teaching-v1")

    def test_process_record_delegates(self):
        self.assertEqual(process_record(load_fixture("fixtures/http_observations.json")[0])["target"]["host"], "secure.example.test")


class Headers(unittest.TestCase):
    def test_names_case_insensitive(self):
        for name in ("content-security-policy", "CONTENT-SECURITY-POLICY", "Content-Security-Policy"):
            r = by_id(scan_observation(obs(headers={name: "default-src 'self'"}), now=NOW))
            self.assertEqual(r["hdr.csp"]["status"], "pass", name)
        r = by_id(scan_observation(obs(headers={"x-FRAME-options": "sameorigin", "STRICT-transport-SECURITY": "max-age=31536000"}), now=NOW))
        self.assertEqual((r["hdr.xfo"]["status"], r["hdr.hsts"]["status"]), ("pass", "pass"))

    def test_presence_is_not_policy(self):
        weak = ["default-src *", "script-src 'unsafe-inline'", "default-src 'self' 'unsafe-eval'", "img-src 'self'", "script-src https:"]
        for v in weak:
            r = by_id(scan_observation(obs(headers={"Content-Security-Policy": v}), now=NOW))
            self.assertEqual(r["hdr.csp"]["status"], "fail", v)
        r = by_id(scan_observation(obs(headers={"Content-Security-Policy": "script-src 'nonce-abc' 'unsafe-inline'"}), now=NOW))
        self.assertEqual(r["hdr.csp"]["status"], "pass")  # nonce neutralises unsafe-inline in modern browsers
        r = by_id(scan_observation(obs(headers={"Content-Security-Policy-Report-Only": "default-src 'self'"}), now=NOW))
        self.assertEqual(r["hdr.csp"]["status"], "fail")
        r = by_id(scan_observation(obs(headers={"Strict-Transport-Security": "max-age=60"}), now=NOW))
        self.assertEqual(r["hdr.hsts"]["status"], "fail")
        r = by_id(scan_observation(obs(headers={"X-Frame-Options": "ALLOW-FROM https://a.test"}), now=NOW))
        self.assertEqual(r["hdr.xfo"]["status"], "fail")

    def test_frame_ancestors_counts_for_xfo(self):
        r = by_id(scan_observation(obs(headers={"Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'"}), now=NOW))
        self.assertEqual(r["hdr.xfo"]["status"], "pass")

    def test_hsts_over_http_does_not_pass(self):
        r = by_id(scan_observation(obs(url="http://x.example.test", headers={"Strict-Transport-Security": "max-age=31536000"}), now=NOW))
        self.assertEqual(r["hdr.hsts"]["status"], "fail")


class Tls(unittest.TestCase):
    def tls(self, **kw):
        t = {"verified": True, "expires_at": "2027-06-01T00:00:00Z"}
        t.update(kw)
        return by_id(scan_observation(obs(tls=t), now=NOW))

    def test_expiry(self):
        self.assertEqual(self.tls()["tls.expiry"]["status"], "pass")
        self.assertEqual(self.tls(expires_at="2026-12-01T00:00:00Z")["tls.expiry"]["status"], "fail")   # expired
        self.assertEqual(self.tls(expires_at="2026-12-20T00:00:00Z")["tls.expiry"]["status"], "fail")   # <14 days
        self.assertEqual(self.tls(expires_at="garbage")["tls.expiry"]["status"], "unknown")

    def test_observed_at_vs_processed_at(self):
        # certificate was valid when observed (2026-01-01), though expired by processing time.
        r = scan_observation(obs(observed_at="2026-01-01T00:00:00Z", tls={"verified": True, "expires_at": "2026-06-01T00:00:00Z"}), now=NOW)
        self.assertEqual(by_id(r)["tls.expiry"]["status"], "pass")
        self.assertEqual(r["observed_at"], "2026-01-01T00:00:00Z")
        self.assertEqual(r["processed_at"], "2026-12-11T00:00:00Z")

    def test_unverified_and_cipher(self):
        self.assertEqual(self.tls(verified=False, error="self signed")["tls.verified"]["status"], "fail")
        self.assertEqual(self.tls(protocol="TLSv1.3", cipher="TLS_AES_256_GCM_SHA384", bits=256)["tls.cipher"]["status"], "pass")
        self.assertEqual(self.tls(protocol="TLSv1.0", cipher="AES128-SHA", bits=128)["tls.cipher"]["status"], "fail")
        self.assertEqual(self.tls(protocol="TLSv1.2", cipher="RC4-SHA", bits=128)["tls.cipher"]["status"], "fail")

    def test_https_without_tls_data_is_unknown(self):
        self.assertEqual(by_id(scan_observation(obs(tls=None), now=NOW))["tls.verified"]["status"], "unknown")


class Cms(unittest.TestCase):
    def test_wordpress_version_is_hint_not_vuln_claim(self):
        body = '<html><head><meta name="GENERATOR" content="WordPress 5.0.1"></head></html>'
        f = by_id(scan_observation(obs(body=body), now=NOW))["cms.generator"]
        self.assertEqual(f["status"], "unknown")
        self.assertIn("unverified hint", f["evidence"])
        self.assertNotIn("vulnerab", f["evidence"].lower())
        self.assertNotIn("outdated", f["evidence"].lower())

    def test_header_detection_and_clean_page(self):
        f = by_id(scan_observation(obs(headers={"X-Generator": "Drupal 9"}, body=""), now=NOW))["cms.generator"]
        self.assertIn("drupal", f["evidence"].lower())
        self.assertEqual(by_id(scan_observation(obs(body="<html></html>"), now=NOW))["cms.generator"]["status"], "pass")

    def test_evidence_sanitised(self):
        body = '<meta name="generator" content="WordPress 6.0 \n<script>alert(1)</script>">'
        f = by_id(scan_observation(obs(body=body), now=NOW))["cms.generator"]
        self.assertNotIn("\n", f["evidence"])


class Scoring(unittest.TestCase):
    def test_bounds_and_unknown_semantics(self):
        mk = lambda st: [{"check_id": c, "status": st} for c in WEIGHTS]
        self.assertEqual(compute(mk("pass"))["score"], 100)
        self.assertEqual(compute(mk("fail"))["score"], 0)
        self.assertIsNone(compute(mk("unknown"))["score"])
        half = mk("pass")
        for f in half[:6]:
            f["status"] = "unknown"
        res = compute(half)
        self.assertEqual(res["score"], 100)           # unknown is excluded, not counted as pass...
        self.assertLess(res["coverage"], 0.5)          # ...and it lowers coverage
        self.assertEqual(res["grade"], "N/A")          # ...and low coverage blocks a grade

    def test_invalid_records_rejected(self):
        for bad in (None, {}, {"url": 3}, {"url": "http://127.0.0.1"}, {"url": "file:///etc/passwd"}):
            with self.assertRaises(ValueError):
                scan_observation(bad)


if __name__ == "__main__":
    unittest.main()
