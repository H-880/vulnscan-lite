import io, json, os, tempfile, threading, unittest
from contextlib import redirect_stdout, redirect_stderr
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from scanner.__main__ import main
from scanner.week1 import check_ssl, fetch_headers, parse_html, scan_to_json
from tests.test_fetcher import lab_policy


class Hnd(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        self.send_response(200); self.send_header("Content-Type", "text/html")
        self.send_header("X-Powered-By", "PHP/7.4"); self.end_headers()
        self.wfile.write(b'<meta name="generator" content="WordPress 6.4">')


class Week1(unittest.TestCase):
    def test_parse_html(self):
        r = parse_html('<meta name="generator" content="Drupal 10">', {"X-Powered-By": "PHP/8.1"})
        self.assertEqual(r["generator_meta"], ["Drupal 10"])
        self.assertEqual(r["cms_hints"][0]["name"], "drupal")
        self.assertEqual(r["x_powered_by"], "PHP/8.1")

    def test_check_ssl_rejects_unsafe_and_http(self):
        self.assertIn("url_rejected", check_ssl("https://127.0.0.1")["error"])
        self.assertIn("not an https", check_ssl("http://example.com", resolver=lambda h, p: ["93.184.216.34"])["error"])

    def test_live_pipeline_against_local_server(self):
        srv = ThreadingHTTPServer(("127.0.0.1", 0), Hnd)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            res = scan_to_json(url=f"http://lab.example.test:{srv.server_address[1]}/", live=True,
                               resolver=lambda h, p: ["127.0.0.1"], ip_policy=lab_policy, allowed_ports=None)
        finally:
            srv.shutdown()
        json.dumps(res)  # must be JSON serialisable
        self.assertEqual(res["raw"]["status"], 200)
        self.assertEqual(res["html"]["cms_hints"][0]["name"], "wordpress")
        self.assertEqual(res["report"]["scoring_scheme"], "teaching-v1")

    def test_cli_fixture_json(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(main(["--fixture", "h2"]), 0)
        out = json.loads(buf.getvalue())
        self.assertEqual(out["report"]["score"], 0)
        self.assertEqual(set(out), {"raw", "html", "report"})

    def test_cli_refuses_without_live_and_unsafe_url(self):
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            main(["--url", "https://example.com"])
        err = io.StringIO()
        with redirect_stderr(err):
            self.assertEqual(main(["--url", "http://169.254.169.254", "--live"]), 2)
        self.assertIn("error", err.getvalue())

    def test_cli_output_file(self):
        p = os.path.join(tempfile.mkdtemp(), "out.json")
        main(["--fixture", "h1", "-o", p])
        self.assertEqual(json.load(open(p))["report"]["grade"], "A+")


if __name__ == "__main__":
    unittest.main()
