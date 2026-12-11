import unittest
from scanner.urlguard import validate_url, URLRejected, is_public_ip
from starter.core import load_fixture


class URLGuard(unittest.TestCase):
    def test_fixture_url_cases(self):
        for case in load_fixture("fixtures/url_cases.json"):
            if case.get("expected") == "reject":
                with self.assertRaises(URLRejected, msg=case["url"]):
                    validate_url(case["url"], resolve=False)
            else:
                self.assertEqual(validate_url(case["url"], resolve=False).host, "demo.example.test")

    def test_rejected_literals_and_schemes(self):
        bad = ["http://127.0.0.1", "http://localhost:80@evil.test", "http://[::1]/", "http://10.0.0.5", "http://192.168.1.1",
               "http://172.16.0.1", "http://169.254.169.254/latest/meta-data", "http://100.64.0.1", "http://0.0.0.0",
               "http://[::ffff:127.0.0.1]/", "http://[::ffff:a9fe:a9fe]/", "http://[fd00::1]/", "http://2130706433/",
               "http://0x7f.1/", "http://127.1/", "ftp://example.com", "file:///etc/passwd", "gopher://x.test",
               "javascript:alert(1)", "https://user:pw@example.com", "http://example.com:22", "http://exa mple.com",
               "", "   ", None, 5]
        for u in bad:
            with self.assertRaises(URLRejected, msg=str(u)):
                validate_url(u, resolve=False)

    def test_dns_all_answers_must_be_public(self):
        pub, priv = "93.184.216.34", "10.1.2.3"
        self.assertEqual(validate_url("https://ok.test", resolver=lambda h, p: [pub]).addresses, (pub,))
        with self.assertRaises(URLRejected):
            validate_url("https://mixed.test", resolver=lambda h, p: [pub, priv])  # one private answer is enough to reject
        with self.assertRaises(URLRejected):
            validate_url("https://internal.test", resolver=lambda h, p: ["127.0.0.1"])
        with self.assertRaises(URLRejected):
            validate_url("https://none.test", resolver=lambda h, p: [])

    def test_bare_domain_gets_https(self):
        self.assertEqual(validate_url("myblog.com", resolve=False).scheme, "https")

    def test_is_public_ip(self):
        for ip in ("8.8.8.8", "2606:4700:4700::1111"):
            self.assertTrue(is_public_ip(ip))
        for ip in ("127.0.0.1", "::1", "169.254.1.1", "10.0.0.1", "224.0.0.1", "::ffff:10.0.0.1", "64:ff9b::7f00:1"):
            self.assertFalse(is_public_ip(ip), ip)


if __name__ == "__main__":
    unittest.main()
