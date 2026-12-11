"""Module 3 - CMS detection from <meta name="generator"> and headers.

We can *detect* a CMS and its advertised version, but we do not ship a
vulnerability/latest-version database (it would go stale; DESIGN_NOTES.md).
A detected version is therefore reported as `unknown` currency, never as
"outdated" or "vulnerable".
"""
import re
from html.parser import HTMLParser
from .model import PASS, UNKNOWN, FAIL, finding, clip

KNOWN = ("wordpress", "drupal", "joomla", "ghost", "typo3", "magento", "shopify", "wix", "squarespace")


class _Gen(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.values = []

    def handle_starttag(self, tag, attrs):
        if tag == "meta":
            a = {k.lower(): (v or "") for k, v in attrs}
            if a.get("name", "").lower() == "generator" and a.get("content"):
                self.values.append(a["content"])


def detect(headers, body):
    sources = []
    if body:
        p = _Gen()
        try:
            p.feed(body[:262144])
        except Exception:
            pass
        sources += [("meta generator", v) for v in p.values]
    for hn in ("x-generator", "x-powered-by"):
        if headers.get(hn):
            sources.append((hn, headers[hn]))
    found = []
    for origin, text in sources:
        low = text.lower()
        for name in KNOWN:
            if name in low:
                m = re.search(r"(\d+(?:\.\d+)+)", text)
                found.append((name, m.group(1) if m else None, origin))
    return found


def check_cms(headers, body):
    cid = "cms.generator"
    found = detect(headers, body)
    if found:
        name, version, origin = found[0]
        if version:
            return finding(cid, UNKNOWN,
                           f"Detected {name} {version} via {origin} (unverified hint). Whether this is current "
                           "cannot be verified offline; compare with the vendor's latest release.")
        return finding(cid, FAIL, f"Detected {name} via {origin}; the generator tag reveals the platform.")
    if body is None:
        return finding(cid, UNKNOWN, "HTML body was not observed, so CMS detection could not run.")
    return finding(cid, PASS, "No CMS generator tag or header found.")
