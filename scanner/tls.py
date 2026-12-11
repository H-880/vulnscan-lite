"""Module 2 - transport / TLS evaluation of an observation's `tls` block."""
from datetime import datetime, timezone
from .model import PASS, FAIL, UNKNOWN, finding, clip

EXPIRY_WARN_DAYS = 14
WEAK_CIPHER_MARKERS = ("RC4", "3DES", "DES-", "NULL", "EXPORT", "MD5", "ANON")
OK_PROTOCOLS = ("TLSv1.2", "TLSv1.3")


def parse_ts(value):
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def check_transport(scheme):
    if scheme == "https":
        return finding("transport.https", PASS, "Target is served over HTTPS.")
    return finding("transport.https", FAIL, "Target is served over plain HTTP; traffic is unencrypted.")


def check_verified(scheme, tls):
    cid = "tls.verified"
    if scheme != "https":
        return finding(cid, FAIL, "No TLS: plain HTTP has no certificate to verify (HTTP never earns a TLS pass).")
    if not tls:
        return finding(cid, UNKNOWN, "HTTPS URL but no TLS data was observed.")
    if tls.get("verified") is True:
        return finding(cid, PASS, "Certificate chain and hostname verified.")
    if tls.get("verified") is False:
        return finding(cid, FAIL, f"Certificate verification failed: {clip(tls.get('error', 'unspecified'))}")
    return finding(cid, UNKNOWN, "TLS block does not say whether verification succeeded.")


def check_expiry(scheme, tls, reference):
    cid = "tls.expiry"
    if scheme != "https" or not tls:
        return finding(cid, UNKNOWN, "No certificate observed, so expiry cannot be evaluated.")
    exp = parse_ts(tls.get("expires_at"))
    if exp is None:
        return finding(cid, UNKNOWN, "Certificate expiry date missing or unparsable.")
    days = (exp - reference).days
    if exp <= reference:
        return finding(cid, FAIL, f"Certificate expired on {exp.isoformat()}.")
    if days < EXPIRY_WARN_DAYS:
        return finding(cid, FAIL, f"Certificate expires in {days} day(s) ({exp.isoformat()}).")
    return finding(cid, PASS, f"Certificate valid until {exp.isoformat()} ({days} days after reference time).")


def check_cipher(scheme, tls):
    cid = "tls.cipher"
    if scheme != "https" or not tls or not (tls.get("protocol") and tls.get("cipher")):
        return finding(cid, UNKNOWN, "Negotiated protocol/cipher not observed.")
    proto, cipher, bits = tls["protocol"], str(tls["cipher"]).upper(), tls.get("bits")
    if proto not in OK_PROTOCOLS:
        return finding(cid, FAIL, f"Negotiated {clip(proto)}; TLS 1.2 or newer required.")
    if any(m in cipher for m in WEAK_CIPHER_MARKERS) or (isinstance(bits, int) and bits < 128):
        return finding(cid, FAIL, f"Weak cipher negotiated: {clip(cipher)} ({bits} bits).")
    return finding(cid, PASS, f"{proto} with {clip(cipher)} ({bits} bits).")
