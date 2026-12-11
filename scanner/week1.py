"""Week 1 deliverable: functions to fetch headers, check SSL and parse HTML,
combined into a single JSON-serialisable result.  All functions are passive
(GET only) and go through the SSRF guard in scanner.urlguard."""
import socket
import ssl
from datetime import datetime, timezone
from .cms import detect, _Gen
from .engine import scan_observation
from .fetcher import fetch, _tls_info
from .urlguard import URLRejected, validate_url


def fetch_headers(url, **kw):
    """Fetch `url` (redirects validated, size/time capped).
    Returns {url, status, headers, redirects, fetch_error?, body?}."""
    return fetch(url, **kw)


def check_ssl(url, timeout=5.0, **kw):
    """Open a TLS connection with the `ssl` library and report certificate
    validity, expiry date and negotiated cipher.  Returns a dict; never raises."""
    out = {"checked": False, "verified": None, "expires_at": None, "days_remaining": None,
           "protocol": None, "cipher": None, "bits": None, "error": None}
    try:
        t = validate_url(url, **{k: v for k, v in kw.items() if k in ("resolver", "ip_policy", "allowed_ports")})
        if t.scheme != "https":
            out["error"] = "not an https URL (no TLS to check)"
            return out
        sock = socket.create_connection((t.addresses[0], t.port), timeout)  # pinned to the validated IP
        try:
            with ssl.create_default_context().wrap_socket(sock, server_hostname=t.host) as s:
                out.update(_tls_info(s), checked=True)
        finally:
            sock.close()
    except URLRejected as e:
        out["error"] = f"url_rejected: {e}"
    except ssl.SSLCertVerificationError as e:
        out.update(checked=True, verified=False, error=e.verify_message or "certificate verification failed")
    except (socket.timeout, TimeoutError):
        out["error"] = "timeout"
    except (OSError, ssl.SSLError):
        out["error"] = "connection_error"
    if out.get("expires_at"):
        exp = datetime.fromisoformat(out["expires_at"].replace("Z", "+00:00"))
        out["days_remaining"] = (exp - datetime.now(timezone.utc)).days
    return out


def parse_html(body, headers=None):
    """Extract generator meta tags and detect CMS hints from HTML + headers."""
    p = _Gen()
    try:
        p.feed((body or "")[:262144])
    except Exception:
        pass
    h = {k.lower(): v for k, v in (headers or {}).items()}
    return {"generator_meta": p.values,
            "x_powered_by": h.get("x-powered-by"),
            "cms_hints": [{"name": n, "version": v, "source": s} for n, v, s in detect(h, body)]}


def scan_to_json(url=None, observation=None, live=False, **kw):
    """Full Week 1 pipeline -> JSON-serialisable dict.
    Offline: pass `observation`.  Live: pass `url` and live=True."""
    if observation is None:
        if not live:
            raise ValueError("live=False requires an observation (offline mode)")
        observation = fetch_headers(url, **kw)
    return {"raw": {k: v for k, v in observation.items() if k != "body"},
            "html": parse_html(observation.get("body"), observation.get("headers")),
            "report": scan_observation(observation, **({"allowed_ports": kw["allowed_ports"]} if "allowed_ports" in kw else {}))}
