"""Remediation tips database: check_id -> {status: text}."""

_HSTS = ("Add to your HTTPS server block.\nNginx:  add_header Strict-Transport-Security "
         "\"max-age=31536000; includeSubDomains\" always;\nApache: Header always set Strict-Transport-Security "
         "\"max-age=31536000; includeSubDomains\"")

REMEDIATION = {
    "hdr.csp": {"fail": "Send an enforcing policy and avoid 'unsafe-inline'/'unsafe-eval'/wildcards. Start with "
                        "Content-Security-Policy-Report-Only, then enforce.\nNginx:  add_header Content-Security-Policy "
                        "\"default-src 'self'; frame-ancestors 'none'\" always;\nApache: Header always set "
                        "Content-Security-Policy \"default-src 'self'; frame-ancestors 'none'\""},
    "hdr.xfo": {"fail": "Prevent clickjacking.\nNginx:  add_header X-Frame-Options \"DENY\" always;\n"
                        "Apache: Header always set X-Frame-Options \"DENY\"\n(or CSP frame-ancestors 'none')."},
    "hdr.hsts": {"fail": _HSTS + "\nServe the site over HTTPS first; HSTS is ignored over HTTP."},
    "transport.https": {"fail": "Obtain a certificate (e.g. free via Let's Encrypt), enable HTTPS and redirect all HTTP to HTTPS.\n"
                                "Nginx:  return 301 https://$host$request_uri;"},
    "tls.verified": {"fail": "Install a certificate from a trusted CA that covers the hostname and includes the full chain.",
                     "unknown": "Re-run the scan with a live TLS handshake so the certificate can be verified."},
    "tls.expiry": {"fail": "Renew the certificate now and automate renewal (e.g. certbot renew timer).",
                   "unknown": "Re-run with a live TLS handshake to read the certificate's expiry date."},
    "tls.cipher": {"fail": "Disable TLS 1.0/1.1 and weak ciphers.\nNginx:  ssl_protocols TLSv1.2 TLSv1.3;\n"
                           "Use a modern profile from Mozilla's SSL Configuration Generator.",
                   "unknown": "Re-run with a live TLS handshake to observe the negotiated protocol and cipher."},
    "banner.server": {"fail": "Hide version banners.\nNginx:  server_tokens off;\nApache: ServerTokens Prod / ServerSignature Off\n"
                              "PHP:    expose_php = Off"},
    "cms.generator": {"fail": "Remove the generator meta tag/header (e.g. WordPress: remove_action('wp_head','wp_generator');).",
                      "unknown": "Verify the detected CMS version against the vendor's current release and update "
                                 "core, themes and plugins; hide the generator tag. If HTML was not observed, re-scan live."},
}
DEFAULT_UNKNOWN = "The check could not be evaluated; re-run the scan once the target is reachable."


def tip(check_id, status):
    if status == "pass":
        return ""
    return REMEDIATION.get(check_id, {}).get(status) or (DEFAULT_UNKNOWN if status == "unknown" else "")
