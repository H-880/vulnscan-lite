"""Module 1 - security header analysis.

Presence alone is not enough (DESIGN_NOTES.md): each header's *value* is
checked against a minimal sane policy.  Header names are case-insensitive.
"""
import re
from .model import PASS, FAIL, UNKNOWN, finding, clip

HSTS_MIN_AGE = 15552000  # 180 days


def normalize_headers(raw):
    """Lower-case names; join duplicate headers with ', '."""
    out = {}
    for k, v in (raw or {}).items():
        if isinstance(v, (list, tuple)):
            v = ", ".join(map(str, v))
        key = str(k).strip().lower()
        out[key] = f"{out[key]}, {v}" if key in out else str(v)
    return out


def _csp_directives(value):
    d = {}
    for part in value.split(";"):
        bits = part.strip().split()
        if bits:
            d.setdefault(bits[0].lower(), bits[1:])
    return d


def check_csp(h):
    cid = "hdr.csp"
    value = h.get("content-security-policy")
    if value is None:
        if "content-security-policy-report-only" in h:
            return finding(cid, FAIL, "Only Content-Security-Policy-Report-Only is set; it reports but does not enforce.")
        return finding(cid, FAIL, "Content-Security-Policy header is missing.")
    d = _csp_directives(value)
    script = d.get("script-src", d.get("default-src"))
    if script is None:
        return finding(cid, FAIL, f"CSP present but has neither default-src nor script-src: {clip(value)}")
    low = [s.lower() for s in script]
    problems = []
    has_nonce = any(s.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) or s == "'strict-dynamic'" for s in low)
    if "'unsafe-inline'" in low and not has_nonce:
        problems.append("'unsafe-inline'")
    if "'unsafe-eval'" in low:
        problems.append("'unsafe-eval'")
    if any(s in ("*", "data:", "http:", "https:") for s in low):
        problems.append("wildcard/scheme-wide source")
    if problems:
        return finding(cid, FAIL, f"CSP present but weak ({', '.join(problems)}): {clip(value)}")
    return finding(cid, PASS, f"CSP enforces a script policy: {clip(value)}")


def check_xfo(h):
    cid = "hdr.xfo"
    xfo = h.get("x-frame-options", "").strip().upper()
    if xfo in ("DENY", "SAMEORIGIN"):
        return finding(cid, PASS, f"X-Frame-Options: {xfo}")
    csp = _csp_directives(h.get("content-security-policy", ""))
    fa = csp.get("frame-ancestors")
    if fa is not None and "*" not in fa:
        return finding(cid, PASS, f"Framing restricted by CSP frame-ancestors {clip(' '.join(fa))}")
    if xfo:
        return finding(cid, FAIL, f"X-Frame-Options has an unsupported/weak value: {clip(xfo)}")
    return finding(cid, FAIL, "No X-Frame-Options header and no CSP frame-ancestors.")


def check_hsts(h, scheme):
    cid = "hdr.hsts"
    value = h.get("strict-transport-security")
    if scheme != "https":
        return finding(cid, FAIL, "Page served over plain HTTP; browsers ignore HSTS on HTTP, so it cannot protect this site.")
    if value is None:
        return finding(cid, FAIL, "Strict-Transport-Security header is missing.")
    m = re.search(r"max-age\s*=\s*\"?(\d+)", value, re.I)
    if not m:
        return finding(cid, FAIL, f"HSTS has no valid max-age: {clip(value)}")
    age = int(m.group(1))
    if age < HSTS_MIN_AGE:
        return finding(cid, FAIL, f"HSTS max-age={age}s is below the {HSTS_MIN_AGE}s (180 day) minimum.")
    return finding(cid, PASS, f"HSTS max-age={age}s: {clip(value)}")


def check_banner(h):
    """Version banners are unverified hints, never proof of vulnerability."""
    cid = "banner.server"
    hits = []
    for name in ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version"):
        v = h.get(name)
        if v and re.search(r"\d+(\.\d+)+|/\d", v):
            hits.append(f"{name}: {clip(v, 80)}")
    if hits:
        return finding(cid, FAIL, "Software version disclosed (" + "; ".join(hits) + "). "
                       "This is an unverified hint, not proof the version is vulnerable.")
    return finding(cid, PASS, "No software version disclosed in Server/X-Powered-By headers.")
