"""Scanner engine: observation dict -> report dict (pure, no network)."""
from datetime import datetime, timezone
from . import headers as H, tls as T, cms as C
from .model import UNKNOWN, finding, clip
from .remediation import tip
from .scoring import CHECK_IDS, SCHEME_VERSION, compute
from .urlguard import validate_url, DEFAULT_PORTS

REPORT_VERSION = 1


def _utc(dt):
    return dt.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z") if dt else None


def scan_observation(obs, *, now=None, allowed_ports=DEFAULT_PORTS):
    """Raises ValueError / URLRejected on invalid or unsafe records."""
    if not isinstance(obs, dict) or not isinstance(obs.get("url"), str):
        raise ValueError("observation must be an object with a string 'url'")
    target = validate_url(obs["url"], resolve=False, allowed_ports=allowed_ports)  # rejects loopback, file:, etc.
    processed_at = now or datetime.now(timezone.utc)
    observed_at = T.parse_ts(obs.get("observed_at"))
    reference = observed_at or processed_at  # expiry is judged at observation time if known

    http = None
    if obs.get("fetch_error"):
        err = clip(obs["fetch_error"], 80)
        findings = [finding(c, UNKNOWN, f"Target could not be observed (fetch error: {err}).") for c in CHECK_IDS]
        tls = obs.get("tls") if isinstance(obs.get("tls"), dict) else None
        if tls and tls.get("verified") is False and target.scheme == "https":  # a failed handshake IS evidence
            findings = [T.check_verified("https", tls) if f["check_id"] == "tls.verified" else f for f in findings]
    else:
        h = H.normalize_headers(obs.get("headers"))
        raw = obs.get("headers") if isinstance(obs.get("headers"), dict) else {}
        http = {"status": obs.get("status") if isinstance(obs.get("status"), int) else None,
                "headers": [[clip(k, 80), clip(v, 200)] for k, v in list(raw.items())[:40]]}
        tls = obs.get("tls") if isinstance(obs.get("tls"), dict) else None
        body = obs.get("body") if isinstance(obs.get("body"), str) else None
        s = target.scheme
        findings = [
            H.check_csp(h), H.check_xfo(h), H.check_hsts(h, s),
            T.check_transport(s), T.check_verified(s, tls), T.check_expiry(s, tls, reference),
            T.check_cipher(s, tls), H.check_banner(h), C.check_cms(h, body),
        ]
    order = {c: i for i, c in enumerate(CHECK_IDS)}
    findings.sort(key=lambda f: order[f["check_id"]])
    for f in findings:
        f["remediation"] = tip(f["check_id"], f["status"])
    summary = compute(findings)
    counts = {k: sum(f["status"] == k for f in findings) for k in ("pass", "fail", "unknown")}
    return {
        "report_version": REPORT_VERSION,
        "scoring_scheme": SCHEME_VERSION,
        "target": {"url": target.url, "host": target.host, "scheme": target.scheme},
        "observed_at": _utc(observed_at),   # when the fixture/live fetch was made (may be null)
        "processed_at": _utc(processed_at),  # when this report was computed
        **summary,
        "counts": counts,
        "http": http,
        "findings": findings,
    }
