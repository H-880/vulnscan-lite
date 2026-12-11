"""Live-fetcher controls, exercised against a local HTTP server (no external network).
Loopback is normally forbidden; tests inject an ip_policy that permits 127.0.0.1 but
still blocks link-local, so the *same* per-hop validation code path is what is tested."""
import ipaddress
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from scanner.fetcher import fetch
from scanner.urlguard import is_public_ip

seen_hosts = []


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        seen_hosts.append(self.headers.get("Host"))
        p = self.path
        if p == "/redir-internal":
            self.send_response(302); self.send_header("Location", "http://169.254.169.254/latest"); self.end_headers()
        elif p.startswith("/loop"):
            self.send_response(302); self.send_header("Location", "/loop"); self.end_headers()
        elif p == "/big":
            self.send_response(200); self.send_header("Content-Type", "text/html"); self.end_headers()
            try:
                self.wfile.write(b"A" * 1_000_000)
            except OSError:
                pass
        elif p == "/slow":
            time.sleep(3)
            self.send_response(200); self.end_headers()
        else:
            self.send_response(200)
            self.send_header("Content-Type", "text/html"); self.send_header("X-Frame-Options", "DENY")
            self.send_header("Server", "Demo/1.2"); self.end_headers()
            self.wfile.write(b'<meta name="generator" content="WordPress 6.4">')


def lab_policy(ip):  # allow loopback for the local test server only
    ip = ipaddress.ip_address(ip)
    return ip.is_loopback or is_public_ip(ip)


class Fetcher(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        cls.port = cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def f(self, path, host="pinned.example.test", resolver=None, **kw):
        return fetch(f"http://{host}:{self.port}{path}", resolver=resolver or (lambda h, p: ["127.0.0.1"]),
                     ip_policy=lab_policy, allowed_ports=None, **kw)

    def test_success_and_pinning(self):
        seen_hosts.clear()
        o = self.f("/")
        self.assertEqual(o["status"], 200)
        self.assertEqual(o["headers"]["x-frame-options"], "DENY")
        self.assertIn("WordPress", o["body"])
        self.assertEqual(seen_hosts[-1], f"pinned.example.test:{self.port}")  # connected to pinned IP, Host kept

    def test_default_policy_blocks_loopback(self):
        o = fetch(f"http://pinned.example.test:{self.port}/", resolver=lambda h, p: ["127.0.0.1"], allowed_ports=None)
        self.assertIn("url_rejected", o["fetch_error"])

    def test_redirect_hop_to_metadata_ip_rejected(self):
        o = self.f("/redir-internal")
        self.assertIn("url_rejected", o["fetch_error"])
        self.assertNotIn("status", o)

    def test_dns_rebinding_second_lookup_never_used(self):
        calls = []

        def rebinding_resolver(host, port):
            calls.append(host)
            return ["127.0.0.1"] if len(calls) == 1 else ["169.254.169.254"]
        o = self.f("/", resolver=rebinding_resolver)
        self.assertEqual(o["status"], 200)
        self.assertEqual(len(calls), 1)  # resolved once; connection used the validated address

    def test_redirect_cap(self):
        self.assertEqual(self.f("/loop", max_redirects=3)["fetch_error"], "too_many_redirects")

    def test_byte_cap(self):
        o = self.f("/big", max_bytes=10_000)
        self.assertTrue(o["body_truncated"])
        self.assertLessEqual(len(o["body"]), 10_000)

    def test_timeout_reports_timeout(self):
        o = self.f("/slow", timeout=0.5, total_timeout=1)
        self.assertEqual(o["fetch_error"], "timeout")

    def test_allowlist_applies(self):
        o = self.f("/", allowed_hosts={"other.example.test"})
        self.assertIn("authorised", o["fetch_error"])

    def test_timeout_flows_to_unknown_report(self):
        from scanner import scan_observation
        r = scan_observation({"url": "https://slow.example.test", "fetch_error": "timeout"})
        self.assertTrue(all(x["status"] == "unknown" for x in r["findings"]))


if __name__ == "__main__":
    unittest.main()
