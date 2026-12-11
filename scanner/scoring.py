"""Teaching score, scheme `teaching-v1`.

score    = 100 * (weight of PASSED checks) / (weight of EVALUATED checks)
coverage = (weight of EVALUATED checks) / (weight of ALL checks)
A check is *evaluated* when its status is pass or fail.  `unknown` is never a
pass and never a fail: it is left out of the score and lowers coverage, so a
missing observation cannot flatter OR punish a site.  If coverage < 50 % no
grade is issued (grade "N/A") and the report says so.

Mapping to the brief's "+10 present / -10 missing": the three header checks
carry weight 10 each, but the result is normalised to a bounded 0-100 range.
"""
SCHEME_VERSION = "teaching-v1"
MIN_COVERAGE_FOR_GRADE = 0.5

WEIGHTS = {
    "hdr.csp": 10, "hdr.xfo": 10, "hdr.hsts": 10,
    "transport.https": 20, "tls.verified": 15, "tls.expiry": 10, "tls.cipher": 10,
    "banner.server": 5, "cms.generator": 10,
}
CHECK_IDS = tuple(WEIGHTS)
_BANDS = [(97, "A+"), (93, "A"), (90, "A-"), (87, "B+"), (83, "B"), (80, "B-"),
          (77, "C+"), (73, "C"), (70, "C-"), (67, "D+"), (63, "D"), (60, "D-")]


def letter(score):
    for floor, g in _BANDS:
        if score >= floor:
            return g
    return "F"


def compute(findings):
    total = sum(WEIGHTS.values())
    evaluated = earned = 0
    for f in findings:
        w = WEIGHTS[f["check_id"]]
        if f["status"] in ("pass", "fail"):
            evaluated += w
            if f["status"] == "pass":
                earned += w
    coverage = round(evaluated / total, 4)
    score = None if evaluated == 0 else round(100 * earned / evaluated)
    if score is None or coverage < MIN_COVERAGE_FOR_GRADE:
        grade = "N/A"
    else:
        grade = letter(score)
    return {"score": score, "grade": grade, "coverage": coverage}
