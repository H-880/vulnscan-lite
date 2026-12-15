"""Turn a report's FAILED checks into ready-to-paste Nginx / Apache settings.
Only `fail` findings are included: `unknown` means we could not test, so we never guess a fix for it."""
import re
from .remediation import tip

CSP = "default-src 'self'; frame-ancestors 'none'"
SNIPPETS = {
    "hdr.csp": {"nginx": f'add_header Content-Security-Policy "{CSP}" always;',
                "apache": f'Header always set Content-Security-Policy "{CSP}"'},
    "hdr.xfo": {"nginx": 'add_header X-Frame-Options "DENY" always;', "apache": 'Header always set X-Frame-Options "DENY"'},
    "hdr.hsts": {"nginx": 'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;   # HTTPS server block only',
                 "apache": 'Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains"   # HTTPS virtual host only'},
    "banner.server": {"nginx": "server_tokens off;", "apache": "ServerTokens Prod\nServerSignature Off"},
    "tls.cipher": {"nginx": "ssl_protocols TLSv1.2 TLSv1.3;", "apache": "SSLProtocol -all +TLSv1.2 +TLSv1.3"},
}
NOTES = {
    "tls.verified": "Install a certificate from a trusted CA that covers this hostname (e.g. certbot). No server setting fixes this.",
    "tls.expiry": "Renew the certificate and automate renewal (e.g. certbot renew). No server setting fixes this.",
    "cms.generator": "Remove the generator tag in your CMS (WordPress: remove_action('wp_head','wp_generator');).",
}


def _host(report):
    h = str(report.get("target", {}).get("host", ""))
    return h if re.fullmatch(r"[a-z0-9.-]{1,253}", h) else "example.com"


TITLES = {"hdr.csp": "Content Security Policy", "hdr.xfo": "Clickjacking protection", "hdr.hsts": "Forced HTTPS (HSTS)",
          "transport.https": "Uses HTTPS", "tls.verified": "Trusted certificate", "tls.expiry": "Certificate expiry",
          "tls.cipher": "Encryption strength", "banner.server": "Server version hidden", "cms.generator": "Site platform hidden"}
HELMET = {"hdr.csp": "  contentSecurityPolicy: { directives: { defaultSrc: [\"'self'\"], frameAncestors: [\"'none'\"] } },",
          "hdr.xfo": "  frameguard: { action: \"deny\" },",
          "hdr.hsts": "  strictTransportSecurity: { maxAge: 31536000, includeSubDomains: true },"}


def build_prompt(report):
    """Prompt for an AI coding assistant. Built ONLY from our own trusted check names and tips, never from
    site-provided evidence (header values / HTML), so a hostile site cannot inject instructions into it."""
    host = _host(report)
    fails = [f for f in report["findings"] if f["status"] == "fail"]
    if not fails:
        return f"A passive scan of {host} found no failed checks, so there is nothing to change.\n"
    lines = [f"I own {host}. A passive security scan found these problems with my web server setup:", ""]
    for f in fails:
        lines.append(f"- {TITLES.get(f['check_id'], f['check_id'])}: {tip(f['check_id'], 'fail').splitlines()[0]}")
    lines += ["", "Please find where my server or app configuration sets these things, propose the smallest changes that fix",
              "only the problems above, show the diff, and explain each change. Do not change anything unrelated and do not touch secrets."]
    return "\n".join(lines) + "\n"


def _express(report, fails, host):
    opts = [HELMET[c] for c in ("hdr.csp", "hdr.xfo", "hdr.hsts") if c in fails]
    body = ["// npm install helmet", 'const helmet = require("helmet");']
    if opts:
        body.append("app.use(helmet({\n" + "\n".join(opts) + "\n}));")
    if "banner.server" in fails:
        body.append('app.disable("x-powered-by");')
    if "transport.https" in fails:
        body.append(f'app.use((req, res, next) => (req.secure ? next() : res.redirect(301, "https://{host}" + req.originalUrl)));  // needs app.set("trust proxy", 1) behind a proxy')
    for cid, note in NOTES.items():
        if cid in fails:
            body.append(f"// {cid}: {note}")
    if "tls.cipher" in fails:
        body.append("// tls.cipher: set minVersion: 'TLSv1.2' in your https.createServer options, or on your proxy.")
    return body if len(body) > 2 else ["// Nothing to fix: no failed checks. (Checks that could not be tested are not included.)"]


def build_config(report, server):
    if server not in ("nginx", "apache", "express", "prompt"):
        raise ValueError("server must be nginx, apache, express or prompt")
    if server == "prompt":
        return build_prompt(report)
    if server == "express":
        host = _host(report)
        fails = {f["check_id"] for f in report["findings"] if f["status"] == "fail"}
        return "\n".join([f"// VulnScan Lite suggestions for {host} (express + helmet)", "// Review and test before applying.", ""] + _express(report, fails, host)) + "\n"
    host = _host(report)
    fails = {f["check_id"] for f in report["findings"] if f["status"] == "fail"}
    out = [f"# VulnScan Lite suggestions for {host} ({server})", "# Review and test before applying (e.g. nginx -t / apachectl configtest)."]
    body = []
    if "transport.https" in fails:
        body.append("# Redirect all HTTP traffic to HTTPS")
        body.append(f"server {{ listen 80; server_name {host}; return 301 https://$host$request_uri; }}" if server == "nginx"
                    else "RewriteEngine On\nRewriteCond %{HTTPS} off\nRewriteRule ^ https://%{HTTP_HOST}%{REQUEST_URI} [R=301,L]")
    for cid in SNIPPETS:
        if cid in fails:
            body.append(f"# fixes {cid}")
            body.append(SNIPPETS[cid][server])
    for cid, note in NOTES.items():
        if cid in fails:
            body.append(f"# {cid}: {note}")
    if not body:
        body.append("# Nothing to fix: no failed checks. (Checks that could not be tested are not included.)")
    return "\n".join(out + [""] + body) + "\n"
