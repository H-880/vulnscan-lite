# Scanning logic (scheme `teaching-v1`)

Every check returns `{check_id, status: pass|fail|unknown, evidence, remediation}`.
**`unknown` is never a pass.** Header names are matched case-insensitively.

| check_id | Weight | PASS when | FAIL when | UNKNOWN when |
|---|---|---|---|---|
| `hdr.csp` | 10 | Enforcing CSP with `default-src`/`script-src`; no `*`, `data:`, `http(s):`, `'unsafe-eval'`, or `'unsafe-inline'` without nonce/hash/strict-dynamic | missing, report-only, no script policy, or weak | - |
| `hdr.xfo` | 10 | `DENY`/`SAMEORIGIN`, or CSP `frame-ancestors` without `*` | missing/other value (`ALLOW-FROM` is obsolete) | - |
| `hdr.hsts` | 10 | HTTPS and `max-age` >= 15,552,000 s (180 d) | missing, short, or page is HTTP (ignored by browsers) | - |
| `transport.https` | 20 | URL scheme is https | http | - |
| `tls.verified` | 15 | chain + hostname verified | failed verification, **or plain HTTP** | https but no TLS data |
| `tls.expiry` | 10 | valid > 14 days at reference time | expired / < 14 days | no cert/date |
| `tls.cipher` | 10 | TLS 1.2/1.3, >= 128 bits, no RC4/3DES/NULL/EXPORT/MD5 | weaker | not observed |
| `banner.server` | 5 | no version in `Server`, `X-Powered-By`, `X-AspNet*` | version disclosed (info-leak only) | - |
| `cms.generator` | 10 | HTML observed, no generator tag/header | generator reveals CMS but no version | CMS **with** version detected (currency unverifiable), or HTML not observed |

**Banners and CMS versions are unverified hints.** The tool ships no vulnerability or "latest version" database
(it would go stale), so it never claims a version is "outdated" or "vulnerable"; it asks you to verify against the vendor.

## Score
`score = 100 * weight(pass) / weight(pass + fail)` - bounded 0-100, `unknown` excluded.
`coverage = weight(pass + fail) / 100` - shown separately everywhere (UI, PDF, API).
If coverage < 50 % the grade is `N/A` (a 100 computed from two checks is not meaningful).
Grade bands: A+ >=97, A >=93, A- >=90, B+ >=87, B >=83, B- >=80, C+ >=77, C >=73, C- >=70, D+ >=67, D >=63, D- >=60, else F.
Reports carry `scoring_scheme`, so scores from different schemes are never compared silently.

## Time
`observed_at` = when the observation was made (fixture/fetch time, may be null); `processed_at` = when the report was computed.
Certificate expiry is judged at `observed_at` when present, otherwise `processed_at`. All stored times are UTC.

## Worked examples (fixtures)
* `h1` secure HTTPS site: 7 pass, 2 unknown -> **100 / A+, coverage 80 %**.
* `h2` plain-HTTP site: 6 fail, 3 unknown -> **0 / F, coverage 70 %**; no TLS pass of any kind.
* `h3` timeout: all unknown -> **score null, grade N/A, coverage 0 %**.
