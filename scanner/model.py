"""Finding model shared by all checks (see CONTRACT.md)."""
import re

PASS, FAIL, UNKNOWN = "pass", "fail", "unknown"
_CTRL = re.compile(r"[\x00-\x1f\x7f]")


def clip(value, limit=200):
    """Strip control characters and cap length. Evidence may contain
    attacker-controlled text (headers/HTML of the scanned site)."""
    text = _CTRL.sub(" ", str(value))
    return text if len(text) <= limit else text[: limit - 1] + "…"


def finding(check_id, status, evidence, remediation=""):
    if status not in (PASS, FAIL, UNKNOWN):
        raise ValueError(f"bad status {status!r}")
    return {
        "check_id": check_id,
        "status": status,
        "evidence": clip(evidence, 300),
        "remediation": remediation,
    }
