"""Compare two reports of the same site (older -> newer)."""


def compare(prev, cur):
    pm = {f["check_id"]: f["status"] for f in prev["findings"]}
    cm = {f["check_id"]: f["status"] for f in cur["findings"]}
    same = prev.get("scoring_scheme") == cur.get("scoring_scheme")
    delta = None
    if same and prev["score"] is not None and cur["score"] is not None:
        delta = cur["score"] - prev["score"]
    return {
        "previous_at": prev.get("processed_at"),
        "score_delta": delta,                      # None when schemes differ or a score is missing
        "same_scheme": same,
        "fixed": [c for c, s in cm.items() if pm.get(c) == "fail" and s == "pass"],
        "new_issues": [c for c, s in cm.items() if s == "fail" and pm.get(c) != "fail"],
        "still_failing": [c for c, s in cm.items() if s == "fail" and pm.get(c) == "fail"],
    }
