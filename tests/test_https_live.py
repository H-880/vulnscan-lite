"""Real TLS handshake against a local HTTPS server (test certificate in tests/data, valid for pinned.example.test)."""
import ipaddress
import ssl
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from scanner.fetcher import fetch
from scanner.urlguard import is_public_ip

DATA = Path(__file__).resolve().parent / "data"


class H(BaseHTTPRequestHandler):          # speaks HTTP/1.0 and closes the connection, like many real servers
    def log_message(self, *a):
        pass

    def do_GET(self):
        self.send_response(200); self.send_header("Content-Type", "text/html"); self.send_header("X-Frame-Options", "DENY"); self.end_headers()
        self.wfile.write(b"<html><meta name=generator content=\"WordPress 6.4\"></html>")


def lab_policy(ip):
    ip = ipaddress.ip_address(ip)
    return ip.is_loopback or is_public_ip(ip)


class HttpsFetch(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); sctx.load_cert_chain(DATA / "test_cert.pem", DATA / "test_key.pem")
        cls.srv.socket = sctx.wrap_socket(cls.srv.socket, server_side=True)
        cls.port = cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown(); cls.srv.server_close()

    def get(self, context=None):
        return fetch(f"https://pinned.example.test:{self.port}/", resolver=lambda h, p: ["127.0.0.1"], ip_policy=lab_policy,
                     allowed_ports=None, context=context, timeout=5, total_timeout=10)

    def test_trusted_certificate_is_read_even_when_the_server_closes_the_connection(self):
        o = self.get(ssl.create_default_context(cafile=str(DATA / "test_cert.pem")))
        self.assertNotIn("fetch_error", o)
        self.assertEqual(o["status"], 200)
        self.assertTrue(o["tls"]["verified"])
        self.assertIn(o["tls"]["protocol"], ("TLSv1.2", "TLSv1.3"))
        self.assertTrue(o["tls"]["cipher"] and o["tls"]["expires_at"].endswith("Z"))
        self.assertEqual(o["headers"]["x-frame-options"], "DENY")
        self.assertIn("WordPress", o["body"])

    def test_untrusted_certificate_is_reported_as_unverified(self):
        o = self.get()                       # default trust store does not know the test certificate
        self.assertEqual(o["fetch_error"], "tls_verification_failed")
        self.assertIs(o["tls"]["verified"], False)

    def test_full_report_from_live_https(self):
        from scanner import scan_observation
        o = self.get(ssl.create_default_context(cafile=str(DATA / "test_cert.pem")))
        st = {f["check_id"]: f["status"] for f in scan_observation(o, allowed_ports=None)["findings"]}
        self.assertEqual((st["transport.https"], st["tls.verified"], st["tls.expiry"], st["tls.cipher"], st["hdr.xfo"]), ("pass",) * 5)


if __name__ == "__main__":
    unittest.main()
