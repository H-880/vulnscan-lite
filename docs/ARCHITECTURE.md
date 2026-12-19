# VulnScan Lite - Architecture

## 1. Components
| Layer | Path | Responsibility |
|---|---|---|
| Scanner core | `scanner/` | Pure checks and scoring. No web framework, no database. |
| - URL guard | `urlguard.py` | http/https only, port allowlist, no URL credentials, every resolved IP must be public. |
| - Checks | `headers.py`, `tls.py`, `cms.py` | CSP, X-Frame-Options, HSTS, HTTPS, certificate, cipher, banners, CMS hints. |
| - Scoring and tips | `scoring.py`, `remediation.py` | Scheme `teaching-v1`; "how to fix" text per check. |
| - Engine | `engine.py` | Observation in, report out. The report keeps a capped, sanitised copy of the response headers for the evidence panel. |
| - Config generator | `configgen.py` | Nginx, Apache, Express (Helmet) settings and an AI-assistant prompt from the failed checks only. |
| - Live fetcher | `fetcher.py` | Optional passive GET with DNS pinning, per-hop validation and size/time/redirect caps. Off by default; when on, only allowlisted hosts are fetched and the demo sites still use recorded data. |
| - CLI | `week1.py`, `__main__.py` | `fetch_headers`, `check_ssl`, `parse_html`; `python -m scanner` prints JSON. |
| Web API | `app/api.py` | Endpoints, authentication, rate limits, security headers. |
| Job runner | `app/jobs.py` | Worker threads and a bounded queue; bounded retries. An inline mode (used by `wsgi.py` in production) runs the scan inside the request. |
| Persistence | `app/store.py` | SQLite: users, hashed tokens (7-day expiry), scans, state machine. |
| Comparison | `app/compare.py` | Diff of two reports of the same site: fixed, new, still failing, score change. |
| PDF | `app/pdfreport.py` | PDF export (reportlab). |
| Dashboard | `app/static/` | Plain HTML/CSS/JS: posture card, check matrix, evidence, fix tabs, checklist, history. |

## 2. Request flow
```
Browser --POST /api/scan {url}--> API: authenticate -> rate limit -> validate_url (SSRF) -> allowlist (live mode)
  -> insert scan (queued, opaque id) -> queue -> 202 {id}
Browser polls GET /api/scan/:id/status
Worker: queued -> running -> scan (fixture or live) -> completed (report stored) | failed (safe message)
Browser: GET /api/scan/:id  -> report + comparison with the previous scan of the same URL
         GET /api/scan/:id/config?server=... , /pdf
```
Job states: `queued -> running -> completed | failed`, plus one bounded retry (`running -> queued`). Illegal transitions are rejected in the store.

## 3. Data model
`users(id, username, salt, pw_hash)` (scrypt) · `tokens(token_hash, user_id, created_at)` (SHA-256 only; refused after 7 days) ·
`scans(id, owner_id, url, state, attempts, timestamps, score, grade, coverage, report)`.
Scan ids are random 128-bit values; every read and delete includes `owner_id` in the SQL, so another user's id looks like "not found". All times are UTC.

## 4. Key design decisions
1. `unknown` is never a pass: it is left out of the score and lowers coverage.
2. Header presence is not policy: values are evaluated.
3. No stale vulnerability claims: banners and CMS versions are unverified hints.
4. Offline first: live fetching needs an explicit switch and an allowlist.
5. DNS rebinding defence: resolve once per hop, connect to the validated address.
7. Recorded demo observations are judged as of their recording time (`scanner/fixtures.py`), so the demo and the tests never change with the calendar.
6. Untrusted output: evidence is sanitised and capped, shown with `textContent`, escaped in the PDF, neutralised in CSV, and never copied into the AI prompt.

## 5. Differences from the brief
| Brief | This implementation |
|---|---|
| Celery/Redis queue | In-process worker pool; Redis/RQ adapter written but untested |
| React frontend | Plain JavaScript dashboard (same API) |
| +10 / -10 header points | Weighted checks normalised to 0-100 |

## 6. Remaining limitations
See `docs/THREAT_MODEL.md`.
